//! Audit events.
//! Events are dispatched only after the store operation that caused them
//! succeeded, so a failed mutation never emits a misleading event.

use std::sync::Mutex;

use crate::model::{Permission, Role};

/// A role/permission change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Roles were attached to a subject.
    RoleAssigned {
        /// Subject (usually a user) ID.
        subject_id: i64,
        /// IDs that were actually attached.
        role_ids: Vec<i64>,
    },
    /// Roles were detached from a subject.
    RoleRevoked {
        /// Subject (usually a user) ID.
        subject_id: i64,
        /// The role that was revoked, when a single role was targeted.
        role: Option<Role>,
        /// IDs that were actually detached.
        role_ids: Vec<i64>,
    },
    /// Permissions were granted to a role.
    PermissionGranted {
        /// The role receiving the permissions.
        role: Role,
        /// IDs that were actually attached.
        permission_ids: Vec<i64>,
    },
    /// Permissions were revoked from a role.
    PermissionRevoked {
        /// The role losing the permissions.
        role: Role,
        /// The permission that was revoked, when a single permission was targeted.
        permission: Option<Permission>,
        /// IDs that were actually detached.
        permission_ids: Vec<i64>,
    },
}

/// Receives events produced by the service.
pub trait EventSink: Send + Sync {
    /// Dispatch one event.
    fn dispatch(&self, event: Event);
}

/// Drops every event.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    fn dispatch(&self, _event: Event) {}
}

/// Stores events in memory; useful in tests and for audit pipelines.
#[derive(Debug, Default)]
pub struct RecordingEventSink {
    events: Mutex<Vec<Event>>,
}

impl RecordingEventSink {
    /// Create an empty recorder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A snapshot of everything dispatched so far.
    #[must_use]
    pub fn events(&self) -> Vec<Event> {
        self.events
            .lock()
            .map(|events| events.clone())
            .unwrap_or_default()
    }

    /// Remove all recorded events.
    pub fn clear(&self) {
        if let Ok(mut events) = self.events.lock() {
            events.clear();
        }
    }
}

impl EventSink for RecordingEventSink {
    fn dispatch(&self, event: Event) {
        if let Ok(mut events) = self.events.lock() {
            events.push(event);
        }
    }
}
