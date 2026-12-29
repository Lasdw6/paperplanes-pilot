//! Error identifiers emitted in a host-assessment report.

use std::io;

macro_rules! wire_values {
    ($name:ident, $value_type:ty, { $($variant:ident => $value:expr),+ $(,)? }) => {
        #[derive(Clone, Copy)]
        pub(super) enum $name { $($variant),+ }

        impl $name {
            #[cfg(test)]
            const ALL: &'static [Self] = &[$(Self::$variant),+];

            const fn wire(self) -> $value_type {
                match self { $(Self::$variant => $value),+ }
            }
        }
    };
}

// Keep these families scoped so a containerd-only issue cannot be sent
// against a Docker or Podman area.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Issue(&'static str, &'static str);

impl Issue {
    pub(super) fn pair(self) -> (&'static str, &'static str) {
        (self.0, self.1)
    }
}

wire_values!(ReadArea, &'static str, {
    Cpu => "cpu",
    Disk => "disk",
    Memory => "memory",
    Network => "network",
    System => "system",
});

wire_values!(ReadIssue, &'static str, {
    FactUnavailable => "fact_unavailable",
    InvalidSource => "invalid_source",
    PermissionDenied => "permission_denied",
    ReadFailed => "read_failed",
    SourceMissing => "source_missing",
    TimedOut => "timed_out",
});

impl ReadArea {
    pub(super) fn issue(self, reason: ReadIssue) -> Issue {
        Issue(self.wire(), reason.wire())
    }

    pub(super) fn io_issue(self, error: &io::Error) -> Issue {
        let reason = match error.kind() {
            io::ErrorKind::PermissionDenied => ReadIssue::PermissionDenied,
            io::ErrorKind::NotFound => ReadIssue::SourceMissing,
            io::ErrorKind::InvalidData => ReadIssue::InvalidSource,
            io::ErrorKind::TimedOut => ReadIssue::TimedOut,
            _ => ReadIssue::ReadFailed,
        };
        self.issue(reason)
    }
}

wire_values!(RuntimeArea, &'static str, {
    Containerd => "containerd",
    Docker => "docker",
    Podman => "podman",
});

wire_values!(RuntimeIssue, &'static str, {
    SocketUnavailable => "runtime_socket_unavailable",
    AccessDenied => "runtime_socket_access_denied",
    VersionUnavailable => "runtime_version_unavailable",
    ContainerListUnavailable => "container_list_unavailable",
    ContainerListTruncated => "container_list_truncated",
    ImageListUnavailable => "image_list_unavailable",
    ImageListTruncated => "image_list_truncated",
    ContainerCgroupUnavailable => "container_cgroup_unavailable",
    CpuLimitUnavailable => "cpu_limit_unavailable",
    MemoryLimitUnavailable => "memory_limit_unavailable",
});

impl RuntimeArea {
    pub(super) fn name(self) -> &'static str {
        self.wire()
    }

    pub(super) fn issue(self, reason: RuntimeIssue) -> Issue {
        Issue(self.wire(), reason.wire())
    }

    pub(super) fn read_failure(self, error: io::Error, issue: Issue) -> Issue {
        if error.kind() == io::ErrorKind::PermissionDenied {
            self.issue(RuntimeIssue::AccessDenied)
        } else {
            issue
        }
    }
}

wire_values!(LocalIssue, (&'static str, &'static str), {
    BlockInventoryUnavailable => ("disk", "block_inventory_unavailable"),
    InvalidBlockInventory => ("disk", "invalid_block_inventory"),
    InvalidDeviceName => ("disk", "invalid_device_name"),
    DiskInventoryTruncated => ("disk", "inventory_truncated"),
    SignatureProbeFailed => ("disk", "signature_probe_failed"),
    ClockStatusUnavailable => ("network", "clock_status_unavailable"),
    DnsUnavailable => ("network", "dns_unavailable"),
    InvalidInterfaceIndex => ("network", "invalid_interface_index"),
    InvalidInterfaceName => ("network", "invalid_interface_name"),
    NetworkInventoryTruncated => ("network", "inventory_truncated"),
    LinkStateUnavailable => ("network", "link_state_unavailable"),
    NetworkProbeFailed => ("network", "network_probe_failed"),
    VirtualizationUnknown => ("system", "virtualization_unknown"),
    KvmPermissionDenied => ("cpu", "kvm_permission_denied"),
    KvmProbeUnavailable => ("cpu", "kvm_probe_unavailable"),
    NumaTopologyUnavailable => ("cpu", "numa_topology_unavailable"),
    InventoryTimedOut => ("inventory", "timed_out"),
    ReportInventoryTruncated => ("inventory", "inventory_partial"),
    CgroupInventoryTruncated => ("inventory", "cgroup_inventory_truncated"),
    CgroupInventoryUnavailable => ("inventory", "cgroup_inventory_unavailable"),
    InvalidPackageInventory => ("inventory", "invalid_package_inventory"),
    PackageInventoryUnavailable => ("inventory", "package_inventory_unavailable"),
    ProcessInventoryTruncated => ("inventory", "process_inventory_truncated"),
    ProcessInventoryUnavailable => ("inventory", "process_inventory_unavailable"),
    WorkloadReportTruncated => ("inventory", "workload_report_truncated"),
    ImageAliasKeyUnavailable => ("images", "image_alias_key_unavailable"),
    ImageNameRedacted => ("images", "image_name_redacted"),
    ImageReportTruncated => ("images", "image_report_truncated"),
    DockerNotRunning => ("docker", "service_not_running"),
    PodmanNotRunning => ("podman", "service_not_running"),
    NamespaceListUnavailable => ("containerd", "namespace_list_unavailable"),
    NamespaceListTruncated => ("containerd", "namespace_list_truncated"),
    NamespaceReadTimedOut => ("containerd", "namespace_read_timed_out"),
    TaskListUnavailable => ("containerd", "task_list_unavailable"),
    TaskListTruncated => ("containerd", "task_list_truncated"),
});

impl From<LocalIssue> for Issue {
    fn from(issue: LocalIssue) -> Self {
        let (area, code) = issue.wire();
        Self(area, code)
    }
}

#[cfg(test)]
pub(super) fn emittable_pairs() -> impl Iterator<Item = (&'static str, &'static str)> {
    LocalIssue::ALL
        .iter()
        .copied()
        .map(|issue| Issue::from(issue).pair())
        .chain(ReadArea::ALL.iter().flat_map(|&area| {
            ReadIssue::ALL
                .iter()
                .map(move |&reason| area.issue(reason).pair())
        }))
        .chain(RuntimeArea::ALL.iter().flat_map(|&area| {
            RuntimeIssue::ALL
                .iter()
                .map(move |&reason| area.issue(reason).pair())
        }))
}
