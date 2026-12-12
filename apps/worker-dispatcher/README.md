# Worker Dispatcher

Consumes approved execution record references from BullMQ. It independently verifies authorization, the approval record, current scan scope, job identity, expiry, relevant lifecycle state, and arguments. Queue access alone conveys no authorization.

The Dispatcher owns Kubernetes execution status. It is the only Vio component authorized to create and manage worker Jobs from registered templates. It monitors status, handles deadlines, cancellation and cleanup, and reconciles execution after failures or restarts. Agent-supplied Pod specs, images, and shell commands are prohibited. Finding Processing handles raw scanner results, normalization, and risk scoring.
