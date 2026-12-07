use super::{
    authority::Authority,
    enrollment::{Enrollment, EnrollmentError},
};
use pilot_proto::{Identity, MAX_SAFE_JSON_INTEGER};
use reqwest::{StatusCode, redirect::Policy};
use rustls::ClientConfig;
use serde::Deserialize;
use serde_json::json;
use std::time::Duration;
use url::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    fence_through: u64,
}

pub(super) async fn authorize(
    console: &Url,
    tls: ClientConfig,
    identity: &Identity,
    enrollment: &Enrollment,
    authority: &Authority,
    pin: &str,
    re_enroll: bool,
) -> Result<u64, EnrollmentError> {
    let mut url = console.clone();
    url.set_scheme("https")
        .map_err(|()| EnrollmentError::AuthorizationUnavailable)?;
    url.set_path("/v0/hosted-state/authorize");

    let kind = if re_enroll { "recovery" } else { "initial" };
    let proof = [
        "paperplanes.hosted-state.v1",
        &identity.account_id,
        &identity.pilot_id,
        &enrollment.host_id,
        kind,
        pin,
    ]
    .join("\n");
    let mut response = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| EnrollmentError::AuthorizationUnavailable)?
        .post(url)
        .json(&json!({
            "host_id": enrollment.host_id,
            "kind": kind,
            "enrollment_sha256": pin,
            "signature": authority.sign_bytes(proof.as_bytes()),
        }))
        .send()
        .await
        .map_err(|_| EnrollmentError::AuthorizationUnavailable)?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::FORBIDDEN => return Err(EnrollmentError::AuthorizationDenied),
        _ => return Err(EnrollmentError::AuthorizationUnavailable),
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| EnrollmentError::AuthorizationUnavailable)?
    {
        if body.len() + chunk.len() > 1024 {
            return Err(EnrollmentError::AuthorizationUnavailable);
        }
        body.extend_from_slice(&chunk);
    }
    let approved: Approval =
        serde_json::from_slice(&body).map_err(|_| EnrollmentError::AuthorizationUnavailable)?;
    if approved.fence_through > MAX_SAFE_JSON_INTEGER {
        return Err(EnrollmentError::AuthorizationUnavailable);
    }
    Ok(approved.fence_through)
}
