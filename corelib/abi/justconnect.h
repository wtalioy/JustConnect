#ifndef JUSTCONNECT_CORE_ABI_H
#define JUSTCONNECT_CORE_ABI_H
#include "constants.h"

#if defined(_WIN32) && defined(JC_BUILDING)
#define JC_API __declspec(dllexport)
#else
#define JC_API
#endif
#ifdef __cplusplus
extern "C" {
#endif

/* ABI/schema v1; JSON bytes are UTF-8, length-delimited, without a trailing NUL.
 * Inputs are borrowed read-only during the call and copied before returning.
 * Nonzero lengths/capacities require valid, non-overlapping caller memory.
 * Outputs and scalar pointers are caller-owned; Go pointers never escape.
 * All length/handle/generation outputs are zeroed on error, except required
 * length on JC_BUFFER_TOO_SMALL. That result never writes or consumes an event.
 * Functions may run concurrently. Only one session can be active at a time.
 */
JC_API uint32_t jc_abi_version(void);
JC_API int32_t jc_build_info(uint32_t abi, uint8_t *output, uint32_t capacity, uint32_t *length);
/* Read current interfaces, IP routes and available policy rules, without modifying network state. */
JC_API int32_t jc_network_snapshot(uint32_t abi, uint8_t *output, uint32_t capacity, uint32_t *length);
/* Pure validation of a length-delimited UTF-8 local controller address; empty selects automatic. */
JC_API int32_t jc_controller_validate(uint32_t abi, const uint8_t *address, uint32_t length);
/* Enumerate verified local controllers without returning control credentials. */
JC_API int32_t jc_controller_snapshot(uint32_t abi, uint8_t *output, uint32_t capacity, uint32_t *length);
/* Pure validation: no session, listeners, DNS or network operations.
 * local_proxy=true requires one fixed IPv4 loopback SOCKS5 listener.
 * Such sessions do not support TUN, capture snapshots, or coexistence updates.
 */
JC_API int32_t jc_config_validate(uint32_t abi, const uint8_t *config, uint32_t length);
JC_API int32_t jc_session_create(uint32_t abi, uint64_t *handle);
/* Start validates and copies config synchronously, then starts asynchronously.
 * Restart requires completed cleanup and all previous events to be read.
 */
JC_API int32_t jc_session_start(uint64_t handle, const uint8_t *config, uint32_t length, uint64_t *generation);
/* Read the next event in FIFO order. JC_END means the session has finished
 * and no events remain. Stop wakes blocked readers and keeps terminal events.
 * A terminal event may include cleanup[] with fixed warning codes from teardown.
 */
JC_API int32_t jc_session_read(uint64_t handle, uint32_t wait_ms, uint8_t *output, uint32_t capacity, uint32_t *length);
/* Coalesce host work notifications for the active session. One current or next
 * blocking read can return JC_TIMEOUT early without consuming an event. */
JC_API int32_t jc_session_wake_read(uint64_t handle);
/* Non-consuming snapshot of the current cleanup step (ASCII, empty when idle).
 * Returns JC_BUSY instead of waiting for a session lock. */
JC_API int32_t jc_session_cleanup_step(uint64_t handle, uint8_t *output, uint32_t capacity, uint32_t *length);
/* Respond only to a matching, already read request in the current generation. */
JC_API int32_t jc_session_respond(uint64_t handle, const uint8_t *response, uint32_t length);
/* Atomically replace protection rules for new connections; output the applied generation. */
JC_API int32_t jc_session_update_policy(uint64_t handle, const uint8_t *policy, uint32_t length, uint64_t *generation);
/* Refresh ordinary upstream selection from observed local system proxy endpoints.
 * Input: {schema_version,generation,system_proxy_endpoints:[literal loopback IP:port],system_proxy_managed:boolean}.
 * Discovery is bounded, cancellable and read-only; no system or Mihomo settings change.
 * New flows use the selected exit. Read acknowledged facts with jc_session_coexistence.
 */
JC_API int32_t jc_session_update_coexistence(uint64_t handle, const uint8_t *state, uint32_t length, uint64_t *generation);
JC_API int32_t jc_session_coexistence(uint64_t handle, uint64_t generation, uint8_t *output, uint32_t capacity, uint32_t *length);
/* Prepare one immutable original-DNS source set for the ready generation, before
 * device attachment. Input: {schema_version,generation,sources:[...]}. The sources
 * use network.original_dns's schema. Read actual endpoints through resources.
 * A failed preparation releases its sockets and permits retry; success seals it.
 */
JC_API int32_t jc_session_prepare_original_dns(uint64_t handle, const uint8_t *sources, uint32_t length, uint64_t *generation);
/* Read parsed campus resources for the requested active generation.
 * Local proxy sessions expose listeners, grants and optional proxy_export_status.
 * This maps configured names and IPv4:port pairs to included, covered, dns_unavailable,
 * unauthorized, protected or sign_in. It never grants access.
 * domain_dns_permissions contains exact names derived from authorized IPv4 DNS answers.
 * A local-proxy snapshot may perform a bounded DNS lookup while the session is active.
 */
JC_API int32_t jc_session_resources(uint64_t handle, uint64_t generation, uint8_t *output, uint32_t capacity, uint32_t *length);
/* Read-only match for {schema_version,generation,host,protocol,port} in the active session.
 * Returns {schema_version,generation,grant,dns,protection,record?} with category codes only.
 * No name lookup, network test, routing change or prediction of service availability.
 */
JC_API int32_t jc_session_describe_route(uint64_t handle, const uint8_t *input, uint32_t size, uint8_t *output, uint32_t capacity, uint32_t *length);
/* Borrow a validated, nonblocking macOS utun fd for the ready generation.
 * Success owns a CLOEXEC duplicate until stop; the original fd and its flags remain
 * caller-owned. Address/routes/DNS and fd namespace ownership belong to the helper.
 * Packets retain native framing; other platforms and the fixture driver return JC_UNSUPPORTED.
 */
JC_API int32_t jc_session_attach_tun(uint64_t handle, uint64_t generation, int32_t fd, uint32_t mtu);
/* Opt in to dns_routes events before campus DNS replies. Acknowledge only after
 * the owned route operation completes. Failure/timeout returns DNS SERVFAIL.
 * The original attach API retains its caller-managed route behavior.
 */
JC_API int32_t jc_session_attach_tun_dns(uint64_t handle, uint64_t generation, int32_t fd, uint32_t mtu);
/* Windows only: borrow an idle overlapped, byte-mode named-pipe CLIENT handle.
 * The confirmed server PID must match helper_pid. Success owns a noninheritable
 * duplicate until stop; no cross-process Wintun pointers or rings are accepted.
 * IPv4 values are address-order integers (192.0.2.1 = 0xc0000201).
 * Frames are a big-endian uint32 length followed by one complete IPv4 packet,
 * limited to mtu. publish_dns_routes is a strict boolean. Other platforms and
 * fixture drivers return JC_UNSUPPORTED. The launcher authenticates the helper.
 */
JC_API int32_t jc_session_attach_windows_pipe(uint64_t handle, uint64_t generation, uint64_t pipe_handle,
    uint32_t helper_pid, uint32_t mtu, uint32_t source_ipv4, uint32_t peer_ipv4, uint32_t publish_dns_routes);
JC_API int32_t jc_session_ack_dns_routes(uint64_t handle, uint64_t generation, uint64_t request_id, uint32_t applied);
/* Stop cancels before waiting; timeout retains the active slot until cleanup.
 * Destroy invalidates only after cleanup. Retry after timeout; repeated destroy
 * succeeds for issued handles. No library unload while the host is alive.
 */
JC_API int32_t jc_session_stop(uint64_t handle, uint32_t wait_ms);
JC_API int32_t jc_session_destroy(uint64_t handle, uint32_t wait_ms);

#ifdef __cplusplus
}
#endif
#endif
