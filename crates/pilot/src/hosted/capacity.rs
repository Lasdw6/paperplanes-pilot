use pilot_proto::MAX_SAFE_JSON_INTEGER;
use reqwest::{Method, StatusCode};
use runtime_client::{HostedCredential, HostedHttp, HostedHttpError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::sync::Mutex as AsyncMutex;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Resources {
    slots: u64,
    cpu_millis: u64,
    memory_bytes: u64,
    disk_bytes: u64,
}

impl Resources {
    fn values(self) -> [u64; 4] {
        [
            self.slots,
            self.cpu_millis,
            self.memory_bytes,
            self.disk_bytes,
        ]
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Report {
    pub capacity: Resources,
    pub headroom: Resources,
    #[serde(skip)]
    pub power: Option<Value>,
}

impl Report {
    fn parse(value: Value, profile: Resources) -> Option<Self> {
        let report: Self = serde_json::from_value(value).ok()?;
        let totals = report.capacity;
        if totals.cpu_millis == 0
            || totals.memory_bytes == 0
            || totals.disk_bytes == 0
            || profile.memory_bytes == 0
            || profile.disk_bytes == 0
            || totals.slots > totals.cpu_millis / profile.cpu_millis.max(1000)
            || totals.slots > totals.memory_bytes / profile.memory_bytes
            || totals.slots > totals.disk_bytes / profile.disk_bytes
        {
            return None;
        }
        report
            .capacity
            .values()
            .into_iter()
            .zip(report.headroom.values())
            .all(|(total, remaining)| remaining <= total && total <= MAX_SAFE_JSON_INTEGER)
            .then_some(report)
    }
}

fn parse_extended(mut response: Value, profile: Resources) -> Option<Report> {
    if !super::valid("RuntimePowerCapacity", &response) {
        return None;
    }
    let mut power = response.as_object_mut()?.remove("power")?;
    // Sandboxes in S3 are part of `asleep`. A count that can't be right is left out.
    if power["in_storage"].as_u64() > power["asleep"].as_u64() {
        power.as_object_mut()?.remove("in_storage");
    }
    let mut report = Report::parse(response, profile)?;
    report.power = Some(power);
    Some(report)
}

/// Why the server takes no new sandboxes because of their image. A runtime before
/// 0.1.0-alpha.29 does not say, and a state that Pilot does not know changes nothing.
fn image_check(response: &mut Value) -> Option<&'static str> {
    let state = response.as_object_mut()?.remove("image")?;
    ["checking", "failed", "timed_out"]
        .into_iter()
        .find(|known| state == *known)
}

/// Without an answer for this long, a check may have ended. A problem stays until an
/// answer says otherwise.
const IMAGE_CHECK_KEPT: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Reader {
    /// The runtime measures for one caller at a time and refuses a second one.
    lane: AsyncMutex<()>,
    /// Kept for a while when the runtime does not answer, so a check does not seem
    /// to end.
    image: Mutex<Option<(&'static str, Instant)>>,
}

impl Reader {
    pub(super) fn image_check(&self) -> Option<&'static str> {
        self.image
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .filter(|(state, answered)| {
                *state != "checking" || answered.elapsed() < IMAGE_CHECK_KEPT
            })
            .map(|(state, _)| state)
    }

    pub(super) async fn read(
        &self,
        runtime: &HostedHttp,
        profile: Resources,
        power: bool,
    ) -> Option<Report> {
        let _lane = self.lane.lock().await;
        let path = if power {
            "/hosted/v1/capacity?power=1&image=1"
        } else {
            "/hosted/v1/capacity?image=1"
        };
        let response = runtime
            .send(
                Method::GET,
                path,
                HostedCredential::Lifecycle,
                &Value::Null,
                Duration::from_secs(2),
            )
            .await;
        let mut response = match response {
            Ok(response) => response,
            Err(HostedHttpError::Status(StatusCode::NOT_FOUND)) => Value::Null,
            Err(_) => return None,
        };
        let image = image_check(&mut response);
        *self.image.lock().unwrap_or_else(|error| error.into_inner()) =
            image.map(|state| (state, Instant::now()));
        if power {
            parse_extended(response, profile)
        } else {
            Report::parse(response, profile)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    const PROFILE: Resources = Resources {
        slots: 1,
        cpu_millis: 1000,
        memory_bytes: 1_073_741_824,
        disk_bytes: 4_294_967_296,
    };

    fn full_server() -> Value {
        json!({
            "capacity": { "slots": 7, "cpu_millis": 8000, "memory_bytes": 16_000_000_000u64, "disk_bytes": 120_000_000_000u64 },
            "headroom": { "slots": 0, "cpu_millis": 0, "memory_bytes": 0, "disk_bytes": 0 }
        })
    }

    async fn read_response(status: &str, body: Value) -> Option<Report> {
        read_with(&Reader::default(), status, body).await
    }

    async fn read_with(reader: &Reader, status: &str, body: Value) -> Option<Report> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let runtime = HostedHttp::new(url, "test-lifecycle", "test-delete", "test-trust").unwrap();
        let body = body.to_string();
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
            assert!(request.starts_with("get /hosted/v1/capacity?image=1 http/1.1"));
            assert!(request.contains("authorization: bearer test-lifecycle"));
            let length = request
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |value| value.trim().parse().unwrap());
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let result = reader.read(&runtime, PROFILE, false).await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn old_and_unavailable_runtimes_leave_capacity_unset() {
        assert!(read_response("404 Not Found", json!(null)).await.is_none());
        assert!(
            read_response("503 Service Unavailable", json!(null))
                .await
                .is_none()
        );
        assert!(read_response("200 OK", json!({})).await.is_none());
    }

    #[tokio::test]
    async fn new_runtime_can_report_a_full_server() {
        let report = read_response("200 OK", full_server()).await.unwrap();
        assert_eq!(report.capacity.slots, 7);
        assert_eq!(report.headroom.values(), [0; 4]);
    }

    #[tokio::test]
    async fn only_a_clear_answer_ends_the_image_check() {
        let reader = Reader::default();
        assert_eq!(reader.image_check(), None);
        for (status, image, expected) in [
            ("200 OK", Some("checking"), Some("checking")),
            // The runtime restarts, or measures for somebody else.
            ("503 Service Unavailable", None, Some("checking")),
            ("200 OK", Some("ready"), None),
            ("200 OK", Some("failed"), Some("failed")),
            ("500 Internal Server Error", None, Some("failed")),
            ("200 OK", Some("timed_out"), Some("timed_out")),
            ("200 OK", Some("a new state"), None),
            ("200 OK", Some("checking"), Some("checking")),
            // Runtimes that do not say.
            ("200 OK", None, None),
            ("200 OK", Some("checking"), Some("checking")),
            ("404 Not Found", None, None),
        ] {
            let mut body = full_server();
            if let Some(image) = image {
                body["image"] = json!(image);
            }
            let report = read_with(&reader, status, body).await;
            assert_eq!(report.is_some(), status == "200 OK", "{status} {image:?}");
            assert_eq!(reader.image_check(), expected, "{status} {image:?}");
        }
        let long_ago = Instant::now().checked_sub(IMAGE_CHECK_KEPT).unwrap();
        for (state, expected) in [
            ("checking", None),
            ("failed", Some("failed")),
            ("timed_out", Some("timed_out")),
        ] {
            *reader.image.lock().unwrap() = Some((state, long_ago));
            assert_eq!(reader.image_check(), expected);
        }
    }

    #[test]
    fn power_capacity_requires_the_explicit_extended_response() {
        let mut response = full_server();
        response["power"] = json!({"active": 2, "asleep": 1, "wake_reserve": 1});
        assert!(Report::parse(response.clone(), PROFILE).is_none());
        let report = parse_extended(response.clone(), PROFILE).unwrap();
        assert_eq!(report.power, Some(response["power"].clone()));
        response["power"]["unrecognized"] = json!(1);
        assert!(parse_extended(response, PROFILE).is_none());
        assert!(parse_extended(full_server(), PROFILE).is_none());
    }

    #[test]
    fn says_how_many_sleeping_sandboxes_are_in_s3() {
        for (in_storage, reported) in [(0, true), (3, true), (4, false)] {
            let mut response = full_server();
            response["power"] =
                json!({"active": 2, "asleep": 3, "in_storage": in_storage, "wake_reserve": 1});
            let mut expected = response["power"].clone();
            if !reported {
                expected.as_object_mut().unwrap().remove("in_storage");
            }
            let report = parse_extended(response, PROFILE).unwrap();
            assert_eq!(report.power, Some(expected));
        }
        for wrong in [json!(-1), json!("3"), json!(null)] {
            let mut response = full_server();
            response["power"] =
                json!({"active": 2, "asleep": 3, "in_storage": wrong, "wake_reserve": 1});
            assert!(parse_extended(response, PROFILE).is_none());
        }
    }

    #[test]
    fn rejects_impossible_totals_but_accepts_zero_total_slots() {
        for field in ["cpu_millis", "memory_bytes", "disk_bytes"] {
            let mut response = full_server();
            response["capacity"][field] = json!(0);
            assert!(Report::parse(response, PROFILE).is_none());
        }
        let mut response = full_server();
        response["capacity"]["cpu_millis"] = json!(6_000);
        assert!(Report::parse(response.clone(), PROFILE).is_none());
        response["capacity"]["slots"] = json!(0);
        assert!(Report::parse(response, PROFILE).is_some());
        let mut response = full_server();
        response["capacity"] = response["headroom"].clone();
        assert!(Report::parse(response, PROFILE).is_none());
    }

    #[test]
    fn rejects_slots_beyond_the_enrolled_profile_budget() {
        for (resource, per_slot) in [
            ("memory_bytes", PROFILE.memory_bytes),
            ("disk_bytes", PROFILE.disk_bytes),
        ] {
            let mut response = full_server();
            response["capacity"][resource] = json!(7 * per_slot - 1);
            assert!(Report::parse(response.clone(), PROFILE).is_none());
            response["capacity"][resource] = json!(7 * per_slot);
            assert!(Report::parse(response, PROFILE).is_some());
        }
    }

    #[test]
    fn rejects_malformed_measurements() {
        for invalid in [
            json!(-1),
            json!(0.5),
            json!("8000"),
            json!(null),
            json!(MAX_SAFE_JSON_INTEGER + 1),
        ] {
            let mut response = full_server();
            response["capacity"]["cpu_millis"] = invalid;
            assert!(Report::parse(response, PROFILE).is_none());
        }
        let mut response = full_server();
        response["headroom"]["slots"] = json!(9);
        assert!(Report::parse(response, PROFILE).is_none());
    }
}
