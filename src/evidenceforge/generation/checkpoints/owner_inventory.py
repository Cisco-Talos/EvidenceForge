"""Explicit persistence inventory for mutable generation state owners."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields, is_dataclass

from .errors import CheckpointError
from .participants import OwnerStateField


def _fields(
    *,
    live: tuple[str, ...] = (),
    incremental: tuple[str, ...] = (),
    rebuilt: tuple[str, ...] = (),
    transient: tuple[str, ...] = (),
) -> tuple[OwnerStateField, ...]:
    """Build one duplicate-free, stable structural owner inventory."""

    classified = (
        *((name, "bounded-live-head") for name in live),
        *((name, "immutable-incremental-segments") for name in incremental),
        *((name, "deterministically-rebuilt") for name in rebuilt),
        *((name, "transient-empty-at-barrier") for name in transient),
    )
    names = [name for name, _ in classified]
    if len(names) != len(set(names)):
        raise ValueError("checkpoint owner inventory contains a duplicate field")
    return tuple(
        OwnerStateField(name, disposition)  # type: ignore[arg-type]
        for name, disposition in sorted(classified)
    )


STATE_MANAGER_CHECKPOINT_FIELDS = _fields(
    live=(
        "_active_pid_reservation_counts",
        "_active_sessions",
        "_authoritative_session_ends",
        "_connection_id_counter",
        "_ended_processes_by_key",
        "_ended_processes_by_object_id",
        "_ended_sessions",
        "_ended_sessions_by_system_end",
        "_ended_sessions_by_username_end",
        "_ended_threads",
        "_fixed_pid_reservations",
        "_linux_logind_session_allocations",
        "_linux_logind_session_block_offsets",
        "_linux_logind_session_counters",
        "_linux_logind_session_initials",
        "_linux_logind_session_last_ids",
        "_linux_pid_allocations",
        "_linux_pid_weekly_churn_prefixes",
        "_logon_id_aliases",
        "_logon_id_aliases_by_target",
        "_logon_id_block_offsets",
        "_logon_id_epochs",
        "_logon_id_host_bases",
        "_logon_id_used_host_bases",
        "_macos_audit_pid_versions",
        "_macos_audit_session_counters",
        "_macos_process_census",
        "_materialization_version",
        "_open_connections",
        "_pid_allocation_count",
        "_pid_allocation_watermark",
        "_pid_bucket_offsets",
        "_pid_candidate_probe_count",
        "_pid_counters",
        "_pid_os",
        "_posix_job_control_reservations",
        "_macos_terminal_sessions",
        "_macos_terminal_slots",
        "_macos_terminal_ordinals",
        "_macos_pipe_counters",
        "_macos_filesystem_directories",
        "_macos_filesystem_inodes",
        "_macos_policy_refusals",
        "_posix_job_control_reservation_counts",
        "_pid_rngs",
        "_pid_sealed_logical_positions",
        "_pid_time_epochs",
        "_process_object_ids",
        "_processes_by_object_id",
        "_reserved_logon_ids",
        "_running_processes",
        "_running_threads",
        "_smb_file_by_share_path",
        "_smb_file_overlay",
        "_system_boot_times",
        "_terminal_connection_ids",
        "_thread_id_counters",
        "_thread_id_rngs",
        "_transient_pid_reservation_counts",
        "_transient_pid_reservations",
        "_windows_session_id_counters",
        "state",
    ),
    incremental=(
        "_macos_audit_identity_intents",
        "_linux_logind_session_used_ids",
        "_logon_id_second_ordinals",
        "_semantic_peer_ordinals",
        "_used_logon_ids",
    ),
    rebuilt=(
        "_connection_expirations",
        "_connection_plan_owner_token",
        "_lock",
        "_materialization_secret",
        "_prepared_state_admission_epoch",
        "_checkpoint_incremental_recorder",
    ),
    transient=(
        "_active_action_cohort_claim",
        "_active_action_cohort_preparations",
        "_active_connection_composite_preparations",
        "_active_connection_preparations",
        "_active_materialization_batch_preparations",
        "_active_materialization_batch_private_rollback",
        "_active_prepared_state_claim",
        "_smb_connection_acknowledging_by_conn_id",
        "_smb_connection_authority_by_conn_id",
        "_smb_connection_conn_id_by_logon_id",
        "_smb_connection_retained_bytes",
        "_smb_file_mutation_acknowledging",
        "_smb_file_mutation_cancelling",
        "_smb_file_mutation_journal_by_operation",
        "_smb_file_mutation_journals",
        "_smb_file_mutation_locator_by_journal_identity",
        "_smb_file_mutation_locator_by_result_identity",
        "_smb_file_mutation_owner_by_file_id",
        "_smb_file_mutation_owner_by_path",
    ),
)


GENERATOR_LIFECYCLE_AUTHORITY_CHECKPOINT_FIELDS = _fields(
    live=(
        "_bootstrap_complete",
        "_bootstrapped_processes",
        "_bootstrapped_sessions",
        "_shards",
        "_watermark",
    ),
    rebuilt=(
        "_acknowledged_prepared_network_receipts",
        "_application_registry",
        "_bootstrap_lock",
        "_detached_network_receipt_bindings",
        "_explicit_proxy_manager",
        "_fixture_parent_backfill",
        "_http_channel_manager",
        "_materialization_batch_transaction_byte_capacity",
        "_materialization_batch_transaction_capacity",
        "_materialization_batch_transaction_condition",
        "_materialization_batch_transaction_generation",
        "_materialization_batch_transaction_high_water",
        "_materialization_batch_transaction_lock",
        "_materialization_batch_transaction_retained_bytes",
        "_materialization_batch_transaction_retained_bytes_high_water",
        "_materialization_batch_transactions",
        "_materialization_batch_transactions_acknowledged",
        "_materialization_batch_transactions_pending",
        "_materialization_batch_transactions_unacknowledged",
        "_network_runtime",
        "_prepared_network_receipt_generation",
        "_prepared_network_receipt_issuance_capacity",
        "_prepared_network_receipt_issuance_generation",
        "_prepared_network_receipt_issuance_lock",
        "_rdp_session_manager",
        "_receipt_secret",
        "_registry",
        "_shadow",
        "_shard_allocation_lock",
        "_shard_count",
        "_smb_channel_manager",
        "_source_timing_planner",
        "_ssh_channel_manager",
        "_state_manager",
    ),
    transient=(
        "_materialization_precommit_hook",
        "_prepared_network_receipt_authorities",
        "_prepared_network_receipt_issuance_generations",
        "_prepared_network_receipt_issuance_receipts",
        "_prepared_network_receipt_issuances",
    ),
)


GENERATOR_LIFECYCLE_AUTHORITY_SHARD_CHECKPOINT_FIELDS = _fields(
    live=("deferred_closes", "process_closes", "strict_markers"),
    rebuilt=(
        "deferred_close_deadlines",
        "deferred_close_order",
        "high_water_entries",
        "lock",
        "process_close_deadlines",
        "process_close_order",
        "strict_deadlines",
    ),
)


SOURCE_TIMING_PLANNER_CHECKPOINT_FIELDS = _fields(
    live=(
        "_admitted_ecar_remote_transports",
        "_admitted_ecar_smb_transports",
        "_admitted_ecar_ssh_transports",
        "_admitted_ecar_transport_transactions",
        "_admitted_process_create_frontiers",
        "_admitted_windows_remote_transports",
        "_admitted_windows_transport_transactions",
        "_ecar_process_create_times",
        "_ecar_transport_close_deadlines",
        "_kerberos_service_times",
        "_latest_session_dependent_descriptions",
        "_latest_session_dependent_times",
        "_latest_session_start_times",
        "_process_dependent_create_times",
        "_runtime_cross_source_sysmon_create_times",
        "_runtime_process_create_times",
        "_runtime_process_execution_times",
        "_runtime_process_credential_times",
        "_sysmon_process_render_create_times",
        "_watermark",
        "_windows_smb_handle_audit_times",
    ),
    rebuilt=(
        "_detached_binding_capacity",
        "_detached_binding_high_water",
        "_detached_binding_owner_marker",
        "_detached_binding_semantic_bytes",
        "_next_preparation_id",
        "_preparation_admission_lock",
        "_preparation_authority_capacity",
        "_preparation_authority_high_water",
        "_preparation_authority_lock",
        "_preparation_claim_semantic_bytes",
        "_preparation_generation_semantic_bytes",
        "_preparation_lane_epoch",
        "_preparation_lock",
        "_preparation_receipt_high_water",
        "_preparation_receipt_semantic_bytes",
        "_preparation_secret",
        "_retained_preparation_plan_operations",
        "_terminal_preparations",
        "clock_profile_name",
        "timing_runtime",
    ),
    transient=(
        "_action_capacity_by_action",
        "_action_capacity_records",
        "_active_preparation_claims",
        "_committed_preparation_receipts",
        "_detached_binding_by_context",
        "_detached_bindings",
        "_preparation_claim_records",
        "_preparation_lane",
        "_preparation_lane_generation",
        "_preparation_lane_marker",
        "_reserved_detached_binding_slots",
        "_reserved_preparation_claim_slots",
        "_reserved_preparation_receipt_slots",
    ),
)


APPLICATION_CHANNEL_REGISTRY_CHECKPOINT_FIELDS = _fields(
    live=("_shards", "_watermark"),
    rebuilt=(
        "_admission_secret",
        "_closed_grace",
        "_directory_lock",
        "_expiry_compaction_cursor",
        "_gate",
        "_max_reusable_per_affinity",
        "_next_prepared_reservation_id",
        "_prepared_lock",
        "_retired_route_compaction_rotations",
        "_retired_route_compaction_seconds",
        "_retired_route_compaction_work",
        "_route_compaction_cursor",
        "_route_partitions",
        "_route_reclaim_cursor",
        "_shard_compaction_cursor",
        "_shard_count",
        "_watermark_lane",
        "_window_end",
        "_window_start",
    ),
    transient=(
        "_acknowledging_admission_results",
        "_acknowledging_close_results",
        "_admission_receipts",
        "_claimed_reservations",
        "_close_receipts",
        "_mutating_affinity_counts",
        "_mutating_channel_ids",
        "_mutating_operation_ids",
        "_mutating_transport_ids",
        "_prepared_affinity_reservations",
        "_prepared_capabilities",
        "_prepared_channel_ids",
        "_prepared_close_capabilities",
        "_prepared_close_commit_journals",
        "_prepared_close_tokens",
        "_prepared_commit_journals",
        "_prepared_operation_ids",
        "_prepared_reservations",
        "_prepared_transport_ids",
        "_recoverable_admission_receipts",
        "_recoverable_admission_results",
        "_recoverable_admission_slots",
        "_recoverable_close_receipts",
        "_recoverable_close_results",
        "_releasing_reservations",
        "_retirement_proofs",
    ),
)


APPLICATION_CHANNEL_SHARD_CHECKPOINT_FIELDS = _fields(
    live=("channels", "operations", "used_operation_ids"),
    rebuilt=(
        "_accounting",
        "active_expiry",
        "closed_expiry",
        "compaction_cursor",
        "expiry_compaction_cursor",
        "lock",
        "lookup_candidates_inspected",
        "operation_blocker_expiry",
        "operation_deletions",
        "shard_id",
        "used_id_deletions",
    ),
)


INTENT_EXECUTION_LEDGER_CHECKPOINT_FIELDS = _fields(
    live=(
        "_aggregates",
        "_hot_identities",
        "_watermark_us",
    ),
    rebuilt=(
        "ground_truth",
        "_authored",
        "_authored_ids",
        "_batch_ledger_id",
        "_batch_prepared_delta_capacity",
        "_batch_prepared_intent_capacity",
        "_batch_reservation_capacity",
        "_hot_identity_capacity",
        "_hot_identity_heap",
        "_identity_sample_limit",
        "_lock",
        "_next_batch_preparation_id",
    ),
    transient=(
        "_batch_capability_locators",
        "_batch_claimed_preparation_id",
        "_batch_claimed_reservations",
        "_batch_committed_receipts",
        "_batch_prepared_commit_plans",
        "_batch_prepared_deltas",
        "_batch_reservations",
        "_batch_reserved_intents",
        "_batch_retained_bytes",
    ),
)


RDP_MANAGER_CHECKPOINT_FIELDS = _fields(
    live=("_shards", "_watermark"),
    rebuilt=(
        "_admission_secret",
        "_affinity_partitions",
        "_application",
        "_directory_lock",
        "_expiry_compaction_cursor",
        "_gate",
        "_manager_id",
        "_max_leases_per_session",
        "_next_prepared_reservation_id",
        "_post_logout_grace",
        "_prepared_lock",
        "_retention_horizon",
        "_route_compaction_cursor",
        "_shard_compaction_cursor",
        "_shard_count",
        "_watermark_lane",
        "_window_end",
        "_window_start",
    ),
    transient=(
        "_admission_receipts",
        "_claimed_admissions",
        "_mutating_logical_session_ids",
        "_prepared_admissions",
        "_prepared_affinity_routes",
        "_prepared_capabilities",
        "_prepared_logical_session_ids",
    ),
)


RDP_SHARD_CHECKPOINT_FIELDS = _fields(
    live=(
        "generation_high_water_mark",
        "leases",
        "maximum_lease_bucket",
        "operations",
        "sessions",
    ),
    rebuilt=(
        "active_leases",
        "active_operations",
        "blocker_expiry",
        "compaction_cursor",
        "connected_sessions",
        "disconnected_sessions",
        "estimated_value_bytes",
        "expiry_compaction_cursor",
        "lease_expiry",
        "lease_route_deletions",
        "lease_routes",
        "lock",
        "logged_out_sessions",
        "logical_lookup_candidates_inspected",
        "operation_deletions",
        "session_expiry",
        "session_route_deletions",
        "session_routes",
        "shard_id",
        "snapshot_cache",
        "snapshot_cache_value_bytes",
    ),
)


NETWORK_TRANSACTION_RUNTIME_CHECKPOINT_FIELDS = _fields(
    live=(
        "_next_point_ordinal",
        "_next_preparation_id",
        "_next_transport_ordinal",
        "_points",
        "_transport_freshness",
        "_transport_records_by_occurrence",
        "_watermark",
    ),
    rebuilt=(
        "_adaptive_transport_reuses",
        "_expiry_heap",
        "_last_result",
        "_live_points",
        "_live_transport_leases",
        "_lock",
        "_peak_transport_bucket_occupancy",
        "_point_state_xor",
        "_secret",
        "_tombstone_points",
        "_tombstone_retention",
        "_transport_buckets",
        "_transport_candidate_inspections",
        "_transport_endpoint_occurrences",
        "_transport_exhaustions",
        "_transport_freshness_deadlines",
        "_transport_lease_deadlines",
        "_transport_state_xor",
        "_window_end",
        "_window_start",
        "cryptographic_material",
        "state_manager",
    ),
    transient=(
        "_adopted_transport_by_preparation",
        "_claimed_composites",
        "_claimed_point_batch_commits",
        "_claimed_point_batches",
        "_claimed_preparations",
        "_open_capabilities_by_identity",
        "_open_objects",
        "_open_point_batch_capabilities_by_identity",
        "_open_point_batch_objects",
        "_open_point_batches",
        "_open_preparations",
        "_pending_transport_leases",
        "_pending_watermark",
        "_point_batch_capabilities",
        "_point_batch_tokens",
        "_preparation_fences",
        "_prepared_capabilities",
        "_prepared_tokens",
        "_reserved_by_preparation",
        "_reserved_deadlines",
        "_reserved_points",
        "_transport_records_by_preparation",
    ),
)


CRYPTOGRAPHIC_MATERIAL_CHECKPOINT_FIELDS = _fields(
    live=("_next_tls_preparation_id", "_tls_rsa_derivation"),
    incremental=(
        "_authorities",
        "_certificates",
        "_dkim_keys",
        "_public_keys",
        "_tls_point_generations",
        "_tls_point_tombstones",
    ),
    rebuilt=(
        "_checkpoint_incremental_recorder",
        "_dkim_key_byte_high_water",
        "_dkim_key_estimated_bytes",
        "_dkim_key_high_water",
        "_dkim_key_state_xor",
        "_tls_canonical_state_xor",
        "_tls_material_capacity",
        "_tls_material_generation_high_water",
        "_tls_material_high_water_bytes",
        "_tls_material_high_water_points",
        "_tls_material_lock",
        "_tls_point_retained_bytes",
        "_tls_preparation_high_water_bytes",
        "_tls_preparation_high_water_overlays",
        "_tls_preparation_secret",
        "_tls_retained_material_bytes",
    ),
    transient=(
        "_tls_claimed_preparations",
        "_tls_claimed_state_components",
        "_tls_claimed_state_xor",
        "_tls_claimed_transactions",
        "_tls_committed_receipts",
        "_tls_dead_claims",
        "_tls_dead_preparations",
        "_tls_new_slot_reservations",
        "_tls_point_reservations",
        "_tls_preparation_retained_bytes",
        "_tls_prepared_capabilities",
        "_tls_prepared_state_components",
        "_tls_prepared_state_xor",
        "_tls_prepared_tokens",
        "_tls_reservation_byte_deltas",
        "_tls_reservation_state_components",
        "_tls_reservation_state_xor",
        "_tls_reserved_material_bytes",
        "_tls_retained_preparation_bytes",
    ),
)


HTTP_CHANNEL_MANAGER_CHECKPOINT_FIELDS = _fields(
    live=("_next_prepared_reservation_id", "_shards", "_watermark"),
    rebuilt=(
        "_admission_secret",
        "_compaction_cursor",
        "_directory_lock",
        "_gate",
        "_manager_id",
        "_operation_budget",
        "_owns_registry",
        "_prepared_lock",
        "_registry",
        "_reuse_guard",
        "_watermark_lane",
    ),
    transient=(
        "_admission_receipts",
        "_claimed_admissions",
        "_prepared_admissions",
        "_prepared_affinity_digests",
        "_prepared_capabilities",
        "_prepared_channel_ids",
    ),
)


HTTP_TRANSPORT_SHARD_CHECKPOINT_FIELDS = _fields(
    live=("transports",),
    rebuilt=("lock", "shard_id", "transport_deletions", "transport_expiry"),
)


HTTP_PACKED_TRANSPORT_STORE_CHECKPOINT_FIELDS = _fields(
    live=("_rows",),
    rebuilt=(
        "_affinity_routes",
        "_channel_routes",
        "_compaction_rotations",
        "_decoded",
        "_decoded_bytes",
        "_lookup_candidates_inspected",
    ),
)


PROXY_CHANNEL_MANAGER_CHECKPOINT_FIELDS = _fields(
    live=("_next_admission_id", "_shards", "_watermark"),
    rebuilt=(
        "_close_guard",
        "_directory_lock",
        "_gate",
        "_idle_timeout",
        "_manager_id",
        "_owns_registry",
        "_prepared_lock",
        "_registry",
        "_shard_count",
        "_window_end",
        "_window_start",
    ),
    transient=(
        "_admission_receipts",
        "_claimed_admissions",
        "_estimated_prepared_bytes",
        "_prepared_admissions",
        "_prepared_affinity_keys",
        "_prepared_capabilities",
        "_prepared_channel_ids",
        "_prepared_origin_transport_ids",
        "_request_snapshots",
    ),
)


PROXY_SIDECAR_SHARD_CHECKPOINT_FIELDS = _fields(
    live=("tunnels",),
    rebuilt=("expiry", "lock", "shard_id"),
)


PROXY_PACKED_TUNNEL_STORE_CHECKPOINT_FIELDS = _fields(
    live=("_rows",),
    rebuilt=(
        "_affinity_routes",
        "_channel_routes",
        "_compaction_rotations",
        "_decoded",
        "_decoded_bytes",
        "_lookup_candidates_inspected",
        "_origin_transport_routes",
    ),
)


SSH_CHANNEL_MANAGER_CHECKPOINT_FIELDS = _fields(
    live=("_next_prepared_reservation_id", "_shards", "_watermark"),
    rebuilt=(
        "_admission_secret",
        "_directory_lock",
        "_gate",
        "_manager_id",
        "_operation_routes",
        "_prepared_lock",
        "_registry",
        "_session_hot_cache",
        "_session_hot_cache_bytes",
        "_session_hot_cache_candidates",
        "_session_hot_cache_lock",
        "_shard_count",
        "_watermark_lane",
        "_window_end",
        "_window_start",
    ),
    transient=(
        "_admission_receipts",
        "_claimed_admissions",
        "_prepared_admissions",
        "_prepared_capabilities",
        "_prepared_channel_ids",
    ),
)


SSH_SIDECAR_SHARD_CHECKPOINT_FIELDS = _fields(
    live=("operations", "sessions"),
    rebuilt=("expiry", "high_water_mark", "lock", "shard_id"),
)


SSH_PACKED_SESSION_STORE_CHECKPOINT_FIELDS = _fields(
    live=("_rows",),
    rebuilt=(
        "_channels",
        "_close_generations",
        "_close_locators",
        "_decoded",
        "_decoded_bytes",
        "_generation_epoch",
        "_handle_generations",
        "lookup_candidates_inspected",
    ),
)


SSH_PACKED_OPERATION_STORE_CHECKPOINT_FIELDS = _fields(
    live=("_rows",),
    rebuilt=("_decoded", "_decoded_bytes"),
)


SSH_OPERATION_ROUTE_CHECKPOINT_FIELDS = _fields(
    rebuilt=(
        "children",
        "lock",
        "lookup_candidates_inspected",
        "operations",
        "partition_id",
    ),
)


SMB_CHANNEL_MANAGER_CHECKPOINT_FIELDS = _fields(
    live=("_next_prepared_reservation_id", "_shards"),
    rebuilt=(
        "_admission_secret",
        "_compaction_cursor",
        "_directory_lock",
        "_exact_route_cache",
        "_gate",
        "_manager_id",
        "_prepared_lock",
        "_registry",
        "_watermark_lane",
        "_window_end",
        "_window_start",
    ),
    transient=(
        "_admission_receipts",
        "_cancelling_admissions",
        "_claimed_admissions",
        "_prepared_admissions",
        "_prepared_capabilities",
    ),
)


SMB_SIDECAR_SHARD_CHECKPOINT_FIELDS = _fields(
    live=("sessions",),
    rebuilt=(
        "deletions",
        "estimated_value_bytes",
        "exact_lookup_candidates_inspected",
        "expiry",
        "lock",
        "maximum_handles_per_operation",
        "maximum_trees_per_session",
        "open_handles",
        "open_trees",
        "shard_id",
        "snapshot_cache",
    ),
)


SMB_SESSION_STORE_CHECKPOINT_FIELDS = _fields(
    live=("_slot_keys", "_slot_values"),
    rebuilt=(
        "_free_handles",
        "_handles",
        "_high_water_mark",
        "_indexers",
        "_indexes",
        "_live_count",
        "_lookup_candidates_inspected",
        "_primary_compaction_cursor",
        "_primary_compaction_rotations",
        "_primary_compaction_seconds",
        "_primary_compaction_work",
        "_primary_peak_entries",
        "_retired_handles",
        "_track_lookup_candidates",
    ),
)


SMB_SESSION_RECORD_CHECKPOINT_FIELDS = _fields(
    live=(
        "additional_handles",
        "additional_trees",
        "affinity_key",
        "first_handle",
        "first_tree",
        "handle_count",
        "metadata_payload",
        "plan_payload",
        "sensor_observations",
        "tree_count",
    ),
)


LOCAL_ARTIFACT_REGISTRY_CHECKPOINT_FIELDS = _fields(
    live=("_eviction_cursor", "_next_reservation_id", "_shards", "_watermark"),
    rebuilt=(
        "_capacity",
        "_capacity_lock",
        "_gate",
        "_high_water_mark",
        "_live_count",
        "_prepared_byte_capacity",
        "_prepared_counts",
        "_prepared_secret",
        "_retention",
        "_route_compaction_cursor",
        "_routes",
        "_shard_capacities",
        "_shard_count",
    ),
    transient=(
        "_placement_observation_claims",
        "_placement_deferred_expiry",
        "_claimed_reservations",
        "_committing_reservations",
        "_prepared_capability_locators",
        "_prepared_commit_locators",
        "_prepared_reservations",
        "_prepared_retained_bytes",
        "_prepared_versions",
        "_publication_group_receipt_locators",
        "_publication_group_receipts",
        "_publication_receipt_locators",
        "_publication_receipts",
    ),
)


LOCAL_ARTIFACT_SHARD_CHECKPOINT_FIELDS = _fields(
    live=("deadlines", "leases", "pending_expiry", "store"),
    rebuilt=("lock", "mutation_version", "shard_id"),
)


LOCAL_ARTIFACT_PACKED_STORE_CHECKPOINT_FIELDS = _fields(
    live=(
        "_active",
        "_withdrawn",
        "_introduced_at_us",
        "_withdrawn_at_us",
        "_payload_arena",
        "_payload_lengths",
        "_payload_overflow",
    ),
    rebuilt=(
        "_application_profile_index",
        "_artifact_digests",
        "_artifact_index",
        "_compaction_rotations",
        "_compaction_work",
        "_content_index",
        "_execution_path_index",
        "_free_handle_count",
        "_free_handle_positions",
        "_free_handles",
        "_high_water",
        "_live",
        "_next_handle",
        "_platforms",
        "_primary",
        "_release_pending",
        "_reserved",
        "_version_digests",
    ),
)


LOCAL_ARTIFACT_DEADLINE_CHECKPOINT_FIELDS = _fields(
    live=("_deadlines", "_orders"),
    rebuilt=(
        "_generations",
        "_heap_deadlines",
        "_heap_generations",
        "_heap_handles",
        "_heap_orders",
        "_heap_size",
        "_high_water",
        "_live",
        "_order_counter",
    ),
)


LOCAL_ARTIFACT_ROUTE_CHECKPOINT_FIELDS = _fields(
    rebuilt=("high_water", "lock", "routes"),
)


REFERENCE_LEASE_INDEX_CHECKPOINT_FIELDS = _fields(
    live=("_expirations", "_leases"),
    rebuilt=("_leased_key_count",),
)


RDP_AFFINITY_PARTITION_CHECKPOINT_FIELDS = _fields(
    rebuilt=(
        "deletions",
        "lock",
        "lookup_candidates_inspected",
        "partition_id",
        "routes",
    ),
)


TIMING_RUNTIME_CHECKPOINT_FIELDS = _fields(
    rebuilt=("_owner_lane_epoch", "_owner_lane_lock", "clocks", "sampler"),
    live=("audit",),
    transient=("_owner_lane",),
)


TIMING_AUDIT_CHECKPOINT_FIELDS = _fields(
    live=(
        "_distribution_counts",
        "_fallback_counts",
        "_mutation_version",
        "_repair_counts",
        "_sample_counts",
        "_saturation_counts",
    ),
    rebuilt=("_lock", "_owner_runtime"),
)


TIMING_RELATIONSHIP_COUNTER_CHECKPOINT_FIELDS = _fields(
    live=("_slots", "_total"),
    rebuilt=("_capacity", "_estimated_slot_bytes"),
)


SOURCE_CLOCK_REGISTRY_CHECKPOINT_FIELDS = _fields(
    rebuilt=(
        "_cache_entry_estimated_bytes",
        "_cache_hit_count",
        "_cache_miss_count",
        "_eviction_count",
        "_high_water_mark",
        "_lock",
        "_lookup_count",
        "_max_cache_entries",
        "_mutation_version",
        "_owner_runtime",
        "_reference_time",
        "_sampler",
        "_states",
        "_value_sampler",
    ),
)


GENERATION_ENGINE_CHECKPOINT_FIELDS = _fields(
    live=(
        "_adversarial_payload_seq",
        "_ambient_registry_state",
        "_anacron_lifecycle_days",
        "_audit_serials",
        "_baseline_rdp_last_session",
        "_baseline_locked_intervals",
        "_baseline_startup_next_age_seconds",
        "_workflow_state",
        "_created_account_effect_times",
        "_created_account_sids",
        "_dhcp_lease_state",
        "_extra_syslog_entry_counts",
        "_extra_syslog_sudo_command_counts",
        "_extra_syslog_sudo_command_host_counts",
        "_gpo_refresh_schedule_state",
        "_hawkes_states",
        "_last_tgt_time",
        "_last_storyline_image",
        "_last_storyline_logon_by_actor_system",
        "_last_storyline_logon_source_by_actor_system",
        "_last_storyline_pid",
        "_last_storyline_process_by_system",
        "_last_storyline_process_command_by_system",
        "_last_storyline_service_by_system",
        "_last_storyline_system",
        "_linux_background_host_profiles",
        "_linux_dbus_bus_ids",
        "_linux_effective_timezones",
        "_linux_polkit_agents",
        "_linux_polkit_session_pools",
        "_linux_resolved_feature_states",
        "_linux_rsyslog_fds",
        "_linux_rsyslog_health",
        "_linux_timezone_mutation_hosts",
        "_machine_ids",
        "_ntp_schedule_state",
        "_package_maintenance_windows",
        "_pending_unlocks",
        "_pending_story_process_terminations",
        "_public_identity_bindings_by_ip",
        "_red_herring_executed",
        "_snapd_active_tasks",
        "_snapd_next_change_id",
        "_spillage_seq",
        "_storyline_account_create_commands",
        "_storyline_executed",
        "_storyline_file_available_at",
        "_storyline_file_source_overrides",
        "_storyline_host_available_at",
        "_storyline_logoff_to_logon",
        "_storyline_logon_registry",
        "_storyline_logon_source_by_id",
        "_storyline_process_refs",
        "_storyline_scheduled_task_commands",
        "_storyline_service_start_types",
        "_storyline_session_end_plans",
        "_storyline_shell_available_at",
        "_storyline_staged_archives",
        "_storyline_start_to_logoff",
        "_system_pids",
        "_timesyncd_first_seen",
        "_timesyncd_last_state",
        "_web_static_cache_seen",
        "_windows_scheduled_task_counts",
        "_windows_scheduled_task_last_seen",
        "malicious_events",
        "red_herring_events",
    ),
    rebuilt=(
        "_macos_installed_provisioning",
        "_macos_execution_metadata",
        "_macos_execution_metadata_ready",
        "_macos_installed_provisioning_lock",
        "_macos_installed_provisioning_ready",
        "_ad_domain",
        "_boot_materialization_existing_system_pids",
        "_boot_materialization_state_time",
        "_boot_materialization_terminal_identity",
        "_boot_materialization_terminal_result",
        "_boot_materialization_transaction",
        "_boot_materialization_transaction_identity",
        "_external_scanner_ips",
        "_external_scanner_weights",
        "_external_outbound_destination_ips",
        "_external_outbound_destination_weights",
        "_generate_owner",
        "_generation_epoch",
        "_graceful_interrupt_requested",
        "_host_activity_profile_cache",
        "_identity_directory",
        "_infra_ips",
        "_initialization_complete",
        "_chronological_es_delivery",
        "_kernel_boot_uptimes",
        "_linux_journald_housekeeping_emitted",
        "_linux_journald_housekeeping_schedules",
        "_netbios_domain",
        "_org_cidr_networks",
        "_pack_traffic_hour_claims",
        "_proxy_routes",
        "_red_herring_by_hour",
        "_scenario_tz",
        "_service_account_delegation_choices",
        "_ssh_user_roster_cache",
        "_source_finalization_authority",
        "_source_finalization_coordinator",
        "_storyline_by_hour",
        "_authored_macos_foreground_deadlines",
        "_storyline_account_lifecycle_cache",
        "_storyline_authored_ip_by_hostname",
        "_storyline_dhcp_times_by_host",
        "_syslog_transport_routes",
        "_system_service_defaults",
        "_user_time_offsets",
        "_workflow_scheduling_enabled",
        "activity_generator",
        "allow_large_workload",
        "application_channel_registry",
        "artifact_dir",
        "authored_intent_ledger",
        "checkpoint_hour_callback",
        "checkpoint_hours",
        "_checkpoint_controller",
        "_checkpoint_participants",
        "_checkpoint_recovery",
        "_checkpoint_synchronization_hook",
        "compiled_scenario",
        "deployment_registry",
        "dispatcher",
        "emitters",
        "end_time",
        "generation_seed",
        "ground_truth_dir",
        "intent_execution_ledger",
        "lifecycle_authority",
        "lifecycle_registry",
        "lifecycle_shadow",
        "network_resolver",
        "oob_hosts",
        "output_dir",
        "output_target",
        "progress_callback",
        "profiler",
        "public_identity_registry",
        "rdp_session_manager",
        "resource_forecast",
        "scenario",
        "scenario_root",
        "source_deployment_compilation",
        "source_timing_planner",
        "start_time",
        "state_manager",
        "storage_world",
        "timing_runtime",
        "warmup_duration",
        "warmup_start_time",
        "workload_estimate",
        "world_model",
        "world_planner",
        "_web_external_client_profiles",
    ),
    transient=(
        "_application_channels_finalized",
        "_closed_emitter_names",
        "_exact_projection_recoveries_finalized",
        "_exact_projection_recovery_dispatcher",
        "_expected_close_emitters",
        "_finalization_aborted",
        "_finalization_complete",
        "_foreground_lifecycles_finalized",
        "_generation_body_completed",
        "_generation_complete",
        "_ids_alert_summary_applied",
        "_linux_sudo_logoffs_finalized",
        "_persistent_smb_terminal_asserted",
        "_rdp_lifecycles_finalized",
        "_source_coordinator_closed",
        "_ssh_lifecycles_finalized",
        "_ids_evaluation_summary",
        "_current_storyline_spec_id",
        "_terminal_owner_snapshot",
        "_terminal_runtime_cleanup_finalized",
        "_terminal_transient_census_asserted",
    ),
)


LIFECYCLE_REGISTRY_CHECKPOINT_FIELDS = _fields(
    live=(
        "_action_cohort_committed_provenance",
        "_action_cohort_provenance_by_operations",
        "_ledger_floor",
        "_partitions",
        "_watermark",
    ),
    rebuilt=(
        "_action_cohort_operation_capacity",
        "_action_cohort_provenance_capacity",
        "_action_cohort_receipt_authority_capacity",
        "_action_cohort_registry_id",
        "_action_cohort_request_byte_capacity",
        "_action_cohort_reservation_capacity",
        "_action_cohort_reserved_key_capacity",
        "_closed_retention",
        "_closed_transport_preparation_condition",
        "_closed_transport_preparation_lock",
        "_closed_transport_registry_id",
        "_gate",
        "_ledger_detail_retention",
        "_next_action_cohort_preparation_id",
        "_next_closed_transport_preparation_id",
        "_next_service_preparation_id",
        "_routes",
        "_service_registry_id",
        "_shard_count",
        "_snapshot_history_limit",
    ),
    transient=(
        "_action_cohort_capability_locators",
        "_action_cohort_certified_authorizations",
        "_action_cohort_claimed_capabilities",
        "_action_cohort_claimed_reservations",
        "_action_cohort_committing_reservations",
        "_action_cohort_expected_receipt_authorities",
        "_action_cohort_pending_provenance_evictions",
        "_action_cohort_pending_provenance_insertions",
        "_action_cohort_provenance_pins",
        "_action_cohort_receipt_authorities",
        "_action_cohort_committed_receipt_authorities",
        "_action_cohort_reservations",
        "_action_cohort_reserved_keys",
        "_action_cohort_retained_request_bytes",
        "_closed_transport_capability_locators",
        "_closed_transport_claimed_reservations",
        "_closed_transport_mutating_keys",
        "_closed_transport_receipts",
        "_closed_transport_reservations",
        "_closed_transport_reserved_keys",
        "_service_capability_locators",
        "_service_claimed_closures",
        "_service_claimed_publications",
        "_service_closure_receipts",
        "_service_closure_reservations",
        "_service_publication_receipts",
        "_service_publication_reservations",
        "_service_reserved_keys",
    ),
)


LIFECYCLE_PARTITION_CHECKPOINT_FIELDS = _fields(
    live=(
        "_barriers",
        "_children_by_parent",
        "_compacted_holds",
        "_compacted_transitions",
        "_foreground_leases",
        "_holds",
        "_ledger_floor",
        "_leases",
        "_live_service_children",
        "_live_children",
        "_live_session_members",
        "_live_transport_bindings_by_session",
        "_members_by_session",
        "_processes",
        "_resource_lease_deadline_bindings",
        "_resource_lease_max_subject_bindings",
        "_retention_lease_deadline_bindings",
        "_retention_lease_max_subject_bindings",
        "_service_bindings_by_process",
        "_service_children_by_parent",
        "_service_process_bindings",
        "_service_process_tombstones",
        "_service_processes_by_service",
        "_services",
        "_sessions",
        "_singleton_leases",
        "_tickets",
        "_transitions",
        "_transport_bindings_by_session",
        "_transport_session_bindings",
        "_transport_session_tombstones",
        "_transports",
        "_watermark",
    ),
    rebuilt=(
        "_active_service_process_bindings",
        "_active_transport_session_bindings",
        "_catalog_lock",
        "_commit_map_backing_bytes",
        "_commit_map_entries",
        "_dependent_aggregate_candidates_inspected",
        "_evicted_bindings",
        "_evicted_processes",
        "_evicted_services",
        "_evicted_sessions",
        "_evicted_transports",
        "_exact_lookup_candidates_inspected",
        "_foreground_lease_deadlines",
        "_high_water_processes",
        "_high_water_sessions",
        "_hold_compaction_pending",
        "_hold_times",
        "_host_lanes",
        "_index_lock",
        "_lease_deadlines",
        "_live_processes",
        "_live_service_instances",
        "_live_sessions",
        "_live_transports",
        "_process_retention_deadlines",
        "_process_starts",
        "_resource_lease_candidates_inspected",
        "_resource_lease_deadlines",
        "_retention_lease_candidates_inspected",
        "_retention_lease_deadlines",
        "_service_process_tombstone_deadlines",
        "_service_retention_deadlines",
        "_service_starts",
        "_session_retention_deadlines",
        "_session_starts",
        "_singleton_lease_deadlines",
        "_singleton_lease_starts",
        "_snapshot_history_limit",
        "_closed_retention",
        "_ledger_detail_retention",
        "_transition_compaction_pending",
        "_transition_times",
        "_transport_retention_deadlines",
        "_transport_session_tombstone_deadlines",
        "_transport_starts",
        "_watermark_gate",
    ),
    transient=("_route_removals",),
)


PROCESS_RUNTIME_CACHE_BUNDLE_CHECKPOINT_FIELDS = _fields(
    live=("_items", "_reverse"),
    rebuilt=("_by_name",),
)


BOUNDED_RUNTIME_CACHE_CHECKPOINT_FIELDS = _fields(
    live=("_records", "_watermark_seconds"),
    rebuilt=(
        "_deadlines",
        "_default_deadline",
        "_estimated_payload_bytes",
        "_expiry_work",
        "_high_water_entries",
        "_lock",
        "_lookup_candidates_inspected",
    ),
)


PROCESS_RUNTIME_REVERSE_CHECKPOINT_FIELDS = _fields(
    live=("_routes",),
    rebuilt=("_estimated_payload_bytes", "_lookup_candidates_inspected"),
)


EXPIRING_INDEX_CHECKPOINT_FIELDS = _fields(
    live=("_items", "_protected"),
    rebuilt=(
        "_compaction_seconds",
        "_compaction_work",
        "_deadline_extractor",
        "_deadlines",
        "_heap",
        "_high_water_mark",
        "_next_order",
        "_orders",
        "_protected_high_water_mark",
        "_retired_heap",
        "_versions",
    ),
)


def assert_complete_owner_inventory(
    owner: object,
    fields: tuple[OwnerStateField, ...],
    *,
    owner_name: str,
) -> None:
    """Reject an owner whose runtime attributes are absent from its inventory."""

    expected = {field.name for field in fields}
    actual = set(_owner_attributes(owner))
    if expected != actual:
        raise CheckpointError(
            f"checkpoint inventory for {owner_name} is incomplete: "
            f"missing={sorted(actual - expected)}, stale={sorted(expected - actual)}"
        )


def assert_owner_inventory_covers(
    owner: object,
    fields: tuple[OwnerStateField, ...],
    *,
    owner_name: str,
) -> None:
    """Reject materialized owner fields absent from an inventory with optional entries."""

    expected = {field.name for field in fields}
    actual = set(_owner_attributes(owner))
    if actual - expected:
        raise CheckpointError(
            f"checkpoint inventory for {owner_name} is incomplete: "
            f"missing={sorted(actual - expected)}"
        )


def assert_transient_owner_state_empty(
    owner: object,
    fields: tuple[OwnerStateField, ...],
    *,
    owner_name: str,
    allow_unmaterialized: bool = False,
) -> None:
    """Reject a barrier while any field classified as transient still owns state."""

    if allow_unmaterialized:
        assert_owner_inventory_covers(owner, fields, owner_name=owner_name)
    else:
        assert_complete_owner_inventory(owner, fields, owner_name=owner_name)
    nonempty: dict[str, object] = {}
    attributes = _owner_attributes(owner)
    for field in fields:
        if field.disposition != "transient-empty-at-barrier":
            continue
        if field.name not in attributes:
            continue
        value = attributes[field.name]
        if value is None or value is False or value == 0:
            continue
        try:
            empty = len(value) == 0  # type: ignore[arg-type]
        except TypeError:
            empty = False
        if not empty:
            nonempty[field.name] = value
    if nonempty:
        raise CheckpointError(
            f"checkpoint barrier for {owner_name} retains transient state: {sorted(nonempty)}"
        )


def _owner_attributes(owner: object) -> Mapping[str, object]:
    """Return exact stored fields for dictionary- or dataclass-slot-backed owners."""

    try:
        return vars(owner)
    except TypeError:
        if is_dataclass(owner) and not isinstance(owner, type):
            return {field.name: getattr(owner, field.name) for field in fields(owner)}
        slot_names: list[str] = []
        for owner_type in reversed(type(owner).__mro__):
            declared = owner_type.__dict__.get("__slots__", ())
            names = (declared,) if isinstance(declared, str) else declared
            slot_names.extend(
                name
                for name in names
                if name not in {"__dict__", "__weakref__"} and hasattr(owner, name)
            )
        if slot_names:
            return {name: getattr(owner, name) for name in slot_names}
        raise CheckpointError(
            f"checkpoint owner {type(owner).__name__} exposes no inspectable stored fields"
        ) from None
