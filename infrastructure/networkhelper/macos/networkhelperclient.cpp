#include "infrastructure/networkhelper/macos/networkhelperclient.h"
#include "infrastructure/networkhelper/macos/helperauthorization.h"
#include "infrastructure/networkhelper/macos/helperidentity.h"
#include "infrastructure/networkhelper/macos/helperregistration.h"
#include "infrastructure/networkhelper/macos/helpertransport.h"
#include "infrastructure/routing/macos/tunroutes.h"
#include "infrastructure/networkaddress/ipv4.h"
#include "infrastructure/systemproxy/platformsystemproxybackend.h"
#include "infrastructure/systemproxy/proxyvalidation.h"
#include <QScopeGuard>
#include <QDebug>
#include <QVariant>
#include <dispatch/dispatch.h>
#include <functional>
#include <algorithm>
#include <mutex>
#include <net/if.h>
#include <unistd.h>

namespace {
using Result = PlatformOperationResult;
using Status = Result::Status;
constexpr int HelperInspectionProbeTimeoutMs=3000;
bool confirmedCaptures(const QJsonObject &capture,QStringList expected)
{
    QStringList actual;
    for (const auto &value : capture["routes"].toArray()) {
        const auto row = value.toObject();
        if (row["applied"].toObject().isEmpty() || row["delete_started"] != false) return false;
        actual.append(row["prefix"].toString());
    }
    actual.sort(); expected.sort(); return actual == expected;
}
std::shared_ptr<int> ownedFd(int descriptor = -1)
{
    return {new int(descriptor),[](int *value) { if (*value >= 0) ::close(*value); delete value; }};
}

class TCPListenerVerifier {
    std::mutex mutex;
    xpc_connection_t channel = nullptr;
public:
    MacHelperIdentity identity{MacHelperAppIdentifier,MacHelperIdentifier};
    ~TCPListenerVerifier()
    {
        if (channel) { xpc_connection_cancel(channel); xpc_release(channel); }
    }
    xpc_connection_t connection()
    {
        const std::lock_guard lock(mutex);
        if (!channel && identity.ready()) {
            channel = xpc_connection_create_mach_service(MacHelperIdentifier,
                dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
            if (channel) {
                xpc_connection_set_event_handler(channel,^(xpc_object_t) {});
                const bool trusted = identity.constrain(channel);
                xpc_connection_resume(channel);
                if (!trusted) { xpc_connection_cancel(channel); xpc_release(channel); channel = nullptr; }
            }
        }
        if (channel) xpc_retain(channel);
        return channel;
    }
    void invalidate(xpc_connection_t transport)
    {
        const std::lock_guard lock(mutex);
        if (channel != transport) return;
        xpc_connection_cancel(channel); xpc_release(channel); channel = nullptr;
    }
};
}

// Called by the embedded Go core. A negative result means the verifier was unavailable.
extern "C" int jc_macos_owns_tcp_listener(int pid, uint16_t port, uint32_t ipv4)
{
    static const auto verifier = std::make_shared<TCPListenerVerifier>();
    const auto transport = verifier->connection();
    if (!transport) return -1;
    const auto release = qScopeGuard([&]{xpc_release(transport);});
    const auto id = QUuid::createUuid();
    auto packet = macHelperRequest("tcp_listener",id,id);
    packet["pid"] = pid;
    packet["port"] = int(port);
    packet["ipv4"] = qint64(ipv4);
    const auto message = macHelperMessage(packet);
    if (!message) return -1;
    struct Reply {
        dispatch_semaphore_t ready = dispatch_semaphore_create(0);
        int owned = -1;
        ~Reply() { dispatch_release(ready); }
    };
    const auto reply = std::make_shared<Reply>();
    const auto service = verifier;
    xpc_connection_send_message_with_reply(transport,message,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^(xpc_object_t response) {
        QJsonObject decoded;
        if (xpc_connection_get_euid(transport) == 0 && service->identity.accepts(response) && readMacHelperMessage(response,decoded))
            if (const auto result = parseMacHelperResponse(decoded,packet); result && !result->mayHaveChanged)
                reply->owned = result->succeeded() ? 1 : 0;
        dispatch_semaphore_signal(reply->ready);
    });
    xpc_release(message);
    if (dispatch_semaphore_wait(reply->ready,dispatch_time(DISPATCH_TIME_NOW,2*NSEC_PER_SEC)) == 0 && reply->owned >= 0)
        return reply->owned;
    verifier->invalidate(transport);
    return -1;
}

struct MacNetworkHelperClient::Native {
    MacNetworkHelperClient *client = nullptr;
    dispatch_queue_t queue = dispatch_queue_create("JustConnect.network.client",DISPATCH_QUEUE_SERIAL);
    xpc_connection_t connection = nullptr;
    bool invalid = false;
    bool peerAuthorized = false;
    MacHelperIdentity identity{MacHelperAppIdentifier,MacHelperIdentifier};
    AuthorizationRef authorization = nullptr;
    QUuid proxyOwner;
    AuthorizationProvider authorize = acquireMacNetworkAuthorization;
    ~Native()
    {
        if (connection) { xpc_connection_cancel(connection); xpc_release(connection); }
        if (authorization) AuthorizationFree(authorization,kAuthorizationFlagDestroyRights);
        dispatch_release(queue);
    }
    void post(std::function<void(MacNetworkHelperClient *)> callback)
    {
        if (client) {
            auto *target = client;
            QMetaObject::invokeMethod(target,[target,callback] { callback(target); },Qt::QueuedConnection);
        }
    }
    // Blocks copy reference parameters as references; retain the weak handle by value.
    void connect(std::weak_ptr<Native> weak)
    {
        if (connection && !invalid) return;
        if (connection) { xpc_connection_cancel(connection); xpc_release(connection); connection = nullptr; }
        invalid = false;
        peerAuthorized = false;
        connection = xpc_connection_create_mach_service(MacHelperIdentifier,queue,XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
        if (!connection) return;
        const auto transport = connection;
        xpc_connection_set_event_handler(connection,^(xpc_object_t event) {
            if (xpc_get_type(event) == XPC_TYPE_ERROR) {
                const auto reason = event == XPC_ERROR_CONNECTION_INVALID ? "invalid"
                    : event == XPC_ERROR_CONNECTION_INTERRUPTED ? "interrupted"
                    : event == XPC_ERROR_TERMINATION_IMMINENT ? "terminating" : "unknown";
                if (auto state = weak.lock(); state && state->connection == transport) {
                    state->invalid = true; state->post([reason](auto *target) { target->disconnected(reason); });
                }
            }
        });
        if (!identity.constrain(connection)) {
            xpc_connection_cancel(connection); xpc_connection_resume(connection); xpc_release(connection); connection = nullptr; return;
        }
        xpc_connection_resume(connection);
    }
};

std::unique_ptr<SystemProxyBackend> MacNetworkHelperClient::makeProxyBackend() const
{
    using Request = std::function<std::optional<SystemProxyCheck>(const char *,const SystemProxyConfig &)>;
    class Backend final : public SystemProxyBackend {
        Request request;
    public:
        explicit Backend(Request request) : request(std::move(request)) {}
        SystemProxyCheck check(const SystemProxyConfig &) override { return inspect(); }
        SystemProxyCheck inspect() override {
            const auto result=request("proxy_inspect",{});
            return result ? *result : PlatformSystemProxyBackend{}.inspect();
        }
        PlatformOperationResult apply(const SystemProxyConfig &config) override {
            const auto result=request("proxy_apply",config);
            return result ? result->result : Result{Status::PermissionDenied,"Browser proxy handoff requires active network ownership."};
        }
        PlatformOperationResult clear() override {
            const auto result=request("proxy_clear",{});
            return result ? result->result : Result{Status::Failed,"Cannot verify browser proxy restoration without the network helper.",true};
        }
    };
    return std::make_unique<Backend>([weak=std::weak_ptr<Native>(native)](const char *operation,const SystemProxyConfig &config) -> std::optional<SystemProxyCheck> {
        const auto state=weak.lock();
        if (!state) return {};
        struct Reply {
            dispatch_semaphore_t ready=dispatch_semaphore_create(0);
            std::optional<SystemProxyCheck> result;
            ~Reply() { dispatch_release(ready); }
        };
        const auto response=std::make_shared<Reply>();
        const auto name=QByteArray(operation);
        const bool inspect=name=="proxy_inspect";
        const auto configuration=inspect || name=="proxy_clear" ? QJsonObject{} : ProxyValidation::json(config);
        dispatch_async(state->queue,^{
            if (state->proxyOwner.isNull()) { dispatch_semaphore_signal(response->ready); return; }
            state->connect(weak);
            auto packet=macHelperRequest(name.constData(),state->proxyOwner,QUuid::createUuid());
            if (!configuration.isEmpty()) packet["configuration"]=configuration;
            const auto message=macHelperMessage(packet);
            if (!state->connection || !message) {
                if (message) xpc_release(message);
                response->result=SystemProxyCheck{{Status::Failed,"The trusted browser proxy channel is unavailable.",!inspect}};
                dispatch_semaphore_signal(response->ready);
                return;
            }
            const auto transport=state->connection;
            xpc_connection_send_message_with_reply(transport,message,state->queue,^(xpc_object_t reply) {
                QJsonObject decoded;
                const auto trusted=xpc_connection_get_euid(transport)==0 && state->identity.accepts(reply) && readMacHelperMessage(reply,decoded);
                const auto parsed=trusted ? parseMacHelperResponse(decoded,packet) : std::nullopt;
                SystemProxyCheck view{parsed.value_or(Result{Status::Failed,"The trusted browser proxy reply is missing or invalid.",!inspect})};
                if (parsed && parsed->succeeded() && inspect) {
                    const auto fields=decoded["proxy"].toObject();
                    view.active=fields["active"].toBool();view.managed=fields["managed"].toBool();
                    for (const auto &value:fields["endpoints"].toArray()) view.endpoints.append(value.toString());
                }
                response->result=view;
                dispatch_semaphore_signal(response->ready);
            });
            xpc_release(message);
        });
        if (dispatch_semaphore_wait(response->ready,dispatch_time(DISPATCH_TIME_NOW,qint64(MacHelperOperationTimeoutMs)*NSEC_PER_MSEC))!=0)
            return SystemProxyCheck{{Status::TimedOut,"The network helper timed out while handling the browser proxy.",!inspect}};
        return response->result;
    });
}

MacNetworkHelperClient::MacNetworkHelperClient(QObject *parent, AuthorizationProvider authorization) : QObject(parent), native(std::make_shared<Native>())
{
    if (authorization) native->authorize = std::move(authorization);
    native->client = this; deadline.setSingleShot(true); deadline.setInterval(MacHelperOperationTimeoutMs);
    connect(&deadline,&QTimer::timeout,this,[this] {
        if (current == State::Inspecting && operation == Operation::Inspect) {
            qWarning("macos_helper probe_timeout limit_ms=%d registered=%d", deadline.interval(), registered);
            probeFailed(); return;
        }
        pendingRequest = {}; closeDevice();
        const bool changed = current == State::Applying || current == State::Extending || current == State::Reconciling || current == State::Restoring || current == State::Acknowledging;
        const Result result{Status::TimedOut,changed ? "Network helper timed out; pending ownership is retained." : "Network helper timed out before applying changes.",changed};
        finish(result,current == State::Acknowledging ? State::CleanupRequired : changed ? State::RecoveryRequired : State::Idle);
        if (changed) emit ownershipLost(result);
    });
}
MacNetworkHelperClient::~MacNetworkHelperClient()
{
    const auto state = native;
    dispatch_sync(state->queue,^{ state->client = nullptr; });
    closeDevice(); native.reset();
}
void MacNetworkHelperClient::setState(State state) { if (current != state) { current = state; emit stateChanged(state); } }
void MacNetworkHelperClient::finish(const Result &result, State state)
{
    const auto elapsed = operationTime.isValid() ? operationTime.elapsed() : 0;
    operationTime.invalidate();
    if (!result.succeeded() && result.status != Status::Cancelled) {
        qWarning("macos_helper operation=%s stage=%s status=%s elapsed_ms=%lld changes_possible=%d",
            qPrintable(QVariant::fromValue(operation).toString()), qPrintable(QVariant::fromValue(current).toString()),
            result.statusName(), elapsed, result.mayHaveChanged);
    } else if (operation == Operation::Inspect || elapsed >= 3000) {
        qInfo("macos_helper operation=%s status=%s elapsed_ms=%lld",
            qPrintable(QVariant::fromValue(operation).toString()), result.statusName(), elapsed);
    }
    deadline.stop(); pendingRequest = {}; setState(state); emit finished(operation,result);
}
void MacNetworkHelperClient::closeDevice()
{
    if (device >= 0) ::close(device);
    device = -1; deviceInfo = {}; networkInfo = {};
}
void MacNetworkHelperClient::inspect(const QUuid &attempt)
{
    if (current != State::Idle || attempt.isNull()) return;
    operation = Operation::Inspect;
    if (!native->identity.ready()) { finish({Status::Unsupported,"A certificate-signed application with hardened runtime is required for network authorization.",false},State::Idle); return; }
    connection = attempt; cancelled = false; registered = false; receipts = {}; outcome = {};
    setState(State::Inspecting);
    if (current!=State::Inspecting) return;
    send("probe");
    if (helperConfirmed) return;
    const auto request=pendingRequest;
    checkMacNetworkHelperApproval([weak=std::weak_ptr<Native>(native),request](Result result) {
        if (auto state=weak.lock(); state && !result.succeeded()) dispatch_async(state->queue,^{
            state->post([request,result](auto *target) {
                if (target->current!=State::Inspecting || target->pendingRequest!=request) return;
                target->finish(result,State::Idle);
            });
        });
    });
}
void MacNetworkHelperClient::apply(const QUuid &owner, const MacHelperConfiguration &config)
{
    if (current != State::Idle) return;
    operation = Operation::Apply;
    if (!parseMacHelperApply(macHelperApplyRequest(owner,QUuid::createUuid(),config))) {
        finish({Status::Failed,"Invalid bounded network configuration.",false},State::Idle); return;
    }
    if (!native->identity.ready()) {
        finish({Status::Unsupported,"A certificate-signed application with hardened runtime is required for network authorization.",false},State::Idle); return;
    }
    connection = owner; configuration = config; cancelled = false; registered = false; receipts = {}; outcome = {};
    setState(State::Inspecting); send("probe");
}
void MacNetworkHelperClient::extend(const QStringList &addresses)
{
    const auto parsed = parseMacHelperExtend(macHelperExtendRequest(connection,QUuid::createUuid(),addresses));
    if (current != State::Active || device < 0 || !parsed || addresses.contains(configuration.address) || addresses.contains(configuration.peer)) {
        emit finished(Operation::Extend,{Status::Failed,"DNS publication requires active ownership and canonical addresses.",false}); return;
    }
    operation = Operation::Extend; pendingTargets = *parsed; outcome = {};
    send("extend"); setState(State::Extending);
}
void MacNetworkHelperClient::reconcile(const QStringList &prefixes)
{
    const auto parsed = parseMacHelperRoutes(macHelperRoutesRequest(connection,QUuid::createUuid(),prefixes));
    if (current != State::Active || device < 0 || !parsed || std::any_of(prefixes.begin(),prefixes.end(),[&](const auto &prefix) {
        return ipv4PrefixContainsAddress(prefix,configuration.address) || ipv4PrefixContainsAddress(prefix,configuration.peer);
    })) {
        emit finished(Operation::Routes,{Status::Failed,"Capture changes require active ownership and canonical non-device prefixes.",false}); return;
    }
    operation = Operation::Routes; pendingTargets = *parsed; outcome = {};
    send("routes"); setState(State::Reconciling);
}
void MacNetworkHelperClient::send(const char *name)
{
    if (!operationTime.isValid()) operationTime.start();
    pendingRequest = QUuid::createUuid();
    const auto request = QByteArray(name) == "apply" ? macHelperApplyRequest(connection,pendingRequest,configuration)
        : QByteArray(name) == "extend" ? macHelperExtendRequest(connection,pendingRequest,pendingTargets)
        : QByteArray(name) == "routes" ? macHelperRoutesRequest(connection,pendingRequest,pendingTargets)
        : macHelperRequest(name,connection,pendingRequest);
    const bool probe = request["operation"]=="probe";
    // A read-only probe cannot leave pending network changes, even after registration.
    deadline.start(probe && operation==Operation::Inspect ? HelperInspectionProbeTimeoutMs : MacHelperOperationTimeoutMs);
    const std::weak_ptr<Native> weak(native);
    dispatch_async(native->queue,^{
        const auto state = weak.lock(); if (!state || !state->client) return;
        state->connect(weak);
        AuthorizationExternalForm external{};
        const bool apply = request["operation"] == "apply";
        const bool needsGrant = apply && !state->peerAuthorized;
        if (!state->connection || !state->identity.ready() || (needsGrant && (!state->authorization
            || AuthorizationMakeExternalForm(state->authorization,&external) != errAuthorizationSuccess))) {
            state->post([request](auto *target) { target->receive(request,{},ownedFd(),false); }); return;
        }
        const auto message = macHelperMessage(request,-1,needsGrant ? &external : nullptr);
        if (!message) { state->post([request](auto *target) { target->receive(request,{},ownedFd(),false); }); return; }
        const auto transport = state->connection;
        xpc_connection_send_message_with_reply(transport,message,state->queue,^(xpc_object_t reply) {
            const auto accepted = weak.lock(); if (!accepted || accepted->connection != transport) return;
            QJsonObject response; int fd = -1;
            const bool trusted = xpc_connection_get_euid(transport) == 0 && accepted->identity.accepts(reply)
                && readMacHelperMessage(reply,response,&fd);
            if (trusted && response["status"]==int(Status::Success)) {
                if (probe && response["authorized"].isBool()) accepted->peerAuthorized=response["authorized"].toBool();
                else if (apply) accepted->proxyOwner=QUuid(request["owner"].toString());
                else if (request["operation"]=="cleanup" && accepted->proxyOwner==QUuid(request["owner"].toString())) accepted->proxyOwner={};
            }
            const bool unavailable = reply == XPC_ERROR_CONNECTION_INVALID || reply == XPC_ERROR_CONNECTION_INTERRUPTED;
            auto descriptor = ownedFd(fd);
            accepted->post([request,response,descriptor,trusted,unavailable](auto *target) { target->receive(request,response,descriptor,trusted,unavailable); });
        });
        xpc_release(message);
    });
}
void MacNetworkHelperClient::probeFailed()
{
    if (cancelled) { finish({Status::Cancelled,"Network setup cancelled.",false},State::Idle); return; }
    if (registered) { finish({Status::Failed,"The trusted root network helper is unavailable.",false,true},State::Idle); return; }
    registered = true; deadline.stop();
    const auto request = pendingRequest = QUuid::createUuid();
    setState(State::Registering);
    if (current != State::Registering || pendingRequest != request) return;
    deadline.start(MacHelperOperationTimeoutMs);
    const std::weak_ptr<Native> weak(native);
    const bool refresh = operation == Operation::Inspect;
    registerMacNetworkHelper(refresh,[weak,request](Result result) {
        if (auto state = weak.lock()) dispatch_async(state->queue,^{ state->post([result,request](auto *target) {
            if (target->current != State::Registering || target->pendingRequest != request) return;
            if (target->cancelled) target->finish({Status::Cancelled,"Network setup cancelled.",false},State::Idle);
            else if (!result.succeeded()) target->finish(result,State::Idle);
            else {
                const auto transport = target->native;
                dispatch_async(transport->queue,^{ transport->invalid = true; });
                target->setState(State::Inspecting); target->send("probe");
            }
        }); });
    });
}
void MacNetworkHelperClient::authorize()
{
    deadline.stop();
    // A completed prompt may only authorize the attempt that opened it.
    const auto request = pendingRequest = QUuid::createUuid();
    setState(State::Authorizing);
    if (current != State::Authorizing || pendingRequest != request) return;
    const std::weak_ptr<Native> weak(native);
    const auto provider = native->authorize;
    dispatch_async(native->queue,^{
        const auto state = weak.lock();
        if (!state) return;
        if (validMacNetworkAuthorization(state->authorization)) {
            state->post([request](auto *target) {
                if (target->current != State::Authorizing || target->pendingRequest != request) return;
                target->send("apply"); target->setState(State::Applying);
            });
            return;
        }
        if (state->authorization) {
            AuthorizationFree(state->authorization,kAuthorizationFlagDestroyRights);
            state->authorization = nullptr;
        }
        const auto authorization = std::shared_ptr<AuthorizationRef>(new AuthorizationRef(nullptr),[](AuthorizationRef *value) {
            if (*value) AuthorizationFree(*value,kAuthorizationFlagDestroyRights);
            delete value;
        });
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
            const auto status = provider(authorization.get());
            const auto state = weak.lock();
            if (!state) return;
            dispatch_async(state->queue,^{
                state->post([status,authorization,request](auto *target) {
                    if (target->current != State::Authorizing || target->pendingRequest != request) return;
                    if (target->cancelled || status == errAuthorizationCanceled) target->finish({Status::Cancelled,"Network authorization cancelled.",false},State::Idle);
                    else if (status != errAuthorizationSuccess) {
                        qWarning("macos_helper authorization osstatus=%d", int(status));
                        target->finish({Status::PermissionDenied,"Network administrator authorization was denied.",false},State::Idle);
                    }
                    else {
                        const auto accepted = target->native;
                        dispatch_async(accepted->queue,^{
                            if (accepted->authorization) AuthorizationFree(accepted->authorization,kAuthorizationFlagDestroyRights);
                            accepted->authorization = *authorization; *authorization = nullptr;
                        });
                        target->send("apply"); target->setState(State::Applying);
                    }
                });
            });
        });
    });
}
void MacNetworkHelperClient::receive(const QJsonObject &request, const QJsonObject &response, std::shared_ptr<int> descriptor, bool trusted, bool unavailable)
{
    if (request["request_id"] != pendingRequest.toString(QUuid::WithoutBraces)) return;
    deadline.stop(); pendingRequest = {};
    const auto parsed = trusted ? parseMacHelperResponse(response,request) : std::nullopt;
    const auto name = request["operation"].toString();
    if (!parsed) {
        if (name != "probe" || !unavailable || registered)
            qWarning("macos_helper invalid_reply request=%s trusted=%d unavailable=%d", qPrintable(name), trusted, unavailable);
        if (name == "probe") {
            if (unavailable) probeFailed();
            else finish({Status::PermissionDenied,"The network service does not have the expected trusted root identity.",false},State::Idle);
            return;
        }
        closeDevice(); const Result failure{Status::Failed,"The trusted network helper reply is missing or invalid; ownership is retained.",name != "cleanup"};
        finish(failure,name == "cleanup" ? State::CleanupRequired : State::RecoveryRequired); emit ownershipLost(failure); return;
    }
    const auto result = *parsed;
    if (name == "probe") {
        if (!result.succeeded()) { finish(result,State::Idle); return; }
        helperConfirmed=true;
        receipts = response["owners"].toArray();
        if (cancelled) finish({Status::Cancelled,"Network setup cancelled.",false},State::Idle);
        else if (operation == Operation::Inspect) finish(result,State::Idle);
        else if (!receipts.isEmpty()) finish({Status::Failed,"Recover or acknowledge previous network ownership before starting a new connection.",false},State::Idle);
        else if (response["authorized"].toBool()) { send("apply"); setState(State::Applying); }
        else authorize();
        return;
    }
    if (name == "apply") {
        if (result.succeeded()) {
            const auto info = response["device"].toObject(); const auto link = info["configuration"].toObject()["applied"].toObject();
            const QJsonArray expected{QJsonObject{{"source",configuration.address},{"peer",configuration.peer},{"netmask","255.255.255.255"}}};
            if (*descriptor < 0 || info["owner"] != request["owner"] || !info["interface"].toString().startsWith("utun")
                || info["index"].toInteger() <= 0 || ::if_nametoindex(info["interface"].toString().toLatin1().constData()) != info["index"].toInteger()
                || link["mtu"] != configuration.mtu || link["ipv4"] != expected) {
                outcome = {Status::Failed,"The delivered device does not match the requested connection.",true};
                setState(State::Restoring); send("restore"); return;
            }
            const auto view = response["network"].toObject(), capture = view["capture"].toObject();
            if (!MacTunRoutes::validRecord(connection,capture) || !confirmedCaptures(capture,configuration.capturePrefixes) || capture["interface"] != info["interface"] || capture["index"] != info["index"]
                || capture["source"] != configuration.address || capture["peer"] != configuration.peer) {
                outcome = {Status::Failed,"The confirmed capture scope differs from its device.",true}; setState(State::Restoring); send("restore"); return;
            }
            device = *descriptor; *descriptor = -1; deviceInfo = info; networkInfo = view;
            if (!cancelled) { finish(result,State::Active); return; }
            outcome = {Status::Cancelled,"Network setup cancelled after restoring its changes.",false};
            closeDevice(); setState(State::Restoring); send("restore"); return;
        }
        if (result.mayHaveChanged) { finish(result,State::RecoveryRequired); return; }
        outcome = cancelled ? Result{Status::Cancelled,"Network setup cancelled.",false} : result;
        setState(State::Acknowledging); send("cleanup"); return;
    }
    if (name == "extend" || name == "routes") {
        if (!result.succeeded()) {
            closeDevice(); auto failure = result; failure.mayHaveChanged = true;
            finish(failure,State::RecoveryRequired); emit ownershipLost(failure); return;
        }
        auto next = configuration;
        if (name == "routes") next.capturePrefixes = pendingTargets;
        else for (const auto &address : pendingTargets) {
            const bool covered = std::any_of(next.capturePrefixes.cbegin(), next.capturePrefixes.cend(), [&](const auto &prefix) {
                return ipv4PrefixContainsAddress(prefix,address);
            });
            if (!covered) next.capturePrefixes.append(address+"/32");
        }
        const auto view = response["network"].toObject(), capture = view["capture"].toObject();
        if (!MacTunRoutes::validRecord(connection,capture) || !confirmedCaptures(capture,next.capturePrefixes)
            || capture["interface"] != deviceInfo["interface"] || capture["index"] != deviceInfo["index"]
            || capture["source"] != configuration.address || capture["peer"] != configuration.peer) {
            closeDevice(); const Result failure{Status::Failed,"Confirmed capture scope differs from its device.",true};
            finish(failure,State::RecoveryRequired); emit ownershipLost(failure); return;
        }
        configuration = next; networkInfo = view;
        pendingTargets.clear();
        if (!cancelled) { finish(result,State::Active); return; }
        outcome = {Status::Cancelled,"Capture update cancelled after restoring its changes.",false};
        closeDevice(); setState(State::Restoring); send("restore"); return;
    }
    if (name == "cleanup") {
        if (!result.succeeded()) finish(result,State::CleanupRequired);
        else finish(outcome,State::Idle);
        return;
    }
    closeDevice();
    if (!result.succeeded()) { finish(result,State::RecoveryRequired); emit ownershipLost(result); return; }
    setState(State::Acknowledging); send("cleanup");
}
void MacNetworkHelperClient::restore()
{
    if (current != State::Active && current != State::RecoveryRequired) return;
    operation = Operation::Restore; outcome = {}; closeDevice(); setState(State::Restoring); send("restore");
}
void MacNetworkHelperClient::recover(const QUuid &owner)
{
    if (current != State::Idle && current != State::RecoveryRequired) return;
    if (owner.isNull()) return;
    operation = Operation::Recover; connection = owner; outcome = {}; closeDevice(); setState(State::Restoring); send("recover");
}
void MacNetworkHelperClient::cleanupRestored(const QUuid &owner)
{
    if (current != State::Idle && current != State::CleanupRequired) return;
    if (owner.isNull()) return;
    operation = Operation::Cleanup; connection = owner; outcome = {}; setState(State::Acknowledging); send("cleanup");
}
void MacNetworkHelperClient::cancel()
{
    cancelled = true;
    if (current == State::Inspecting || current == State::Registering || current == State::Authorizing) {
        finish({Status::Cancelled,"Network setup cancelled before applying changes.",false},State::Idle); return;
    }
    if (current == State::Active || current == State::RecoveryRequired) restore();
}
void MacNetworkHelperClient::disconnected(const char *reason)
{
    helperConfirmed=false;
    if (current != State::Active && current != State::Extending && current != State::Reconciling) return;
    qWarning("macos_helper xpc=%s stage=%s", reason, qPrintable(QVariant::fromValue(current).toString()));
    closeDevice(); const Result result{Status::Failed,"Network helper ownership was lost; stop the core and recover before reconnecting.",true};
    finish(result,State::RecoveryRequired); emit ownershipLost(result);
}
