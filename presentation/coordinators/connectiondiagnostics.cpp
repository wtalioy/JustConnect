#include "connectiondiagnostics.h"
#include "application/connectionsession.h"
#include "application/networkpolicysession.h"
#include "application/networkprotection.h"
#include "application/systemproxysession.h"
#include "application/applicationconstants.h"
#include <QCoreApplication>
#include <QSysInfo>
#include <QHostAddress>
#include <QHash>
#include <QUrl>

namespace {
enum EventKind { Progress, Notice, Failure };
struct Event { EventKind kind; const char *label; };

// Only these stable codes can enter the report. Raw platform or server messages stay out.
const QHash<QString,Event> events{
    {"sign_in_page_requested", {Progress, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Sign-in page requested")}},
    {"sign_in_page_loaded", {Progress, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Sign-in page loaded")}},
    {"sign_in_result_submitted", {Progress, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Web result submitted for verification")}},
    {"sign_in_restored", {Progress, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Saved sign-in restored")}},
    {"sign_in_confirmed", {Progress, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Gateway confirmed sign-in")}},
    {"verification_requested", {Progress, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Additional verification requested")}},
    {"verification_submitted", {Progress, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Verification response submitted")}},
    {"sign_in_cancelled", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Sign-in cancelled")}},
    {"sign_in_page_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Could not load the sign-in page")}},
    {"sign_in_address_rejected", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Sign-in address or callback blocked")}},
    {"sign_in_certificate_rejected", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Sign-in page certificate rejected")}},
    {"sign_in_browser_unavailable", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Sign-in browser could not start")}},
    {"authentication_started", {Progress, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Sign-in started")}},
    {"transport_connected", {Progress, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Tunnel established")}},
    {"manifest_cached", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Using cached gateway information")}},
    {"local_controller_real_dns", {Progress, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Clash controller detected")}},
    {"local_controller_ambiguous", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Multiple local controllers found")}},
    {"local_controller_unavailable", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Local controller unavailable")}},
    {"coexistence_refresh_failed", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Could not refresh the ordinary exit")}},
    {"browser_proxy_changed_externally", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Another app changed the system proxy")}},
    {"browser_proxy_observation_unavailable", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","System proxy state unavailable")}},
    {"browser_proxy_settings_unsupported", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Unsupported system proxy settings")}},
    {"browser_proxy_listener_unverified", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","System proxy listener unconfirmed")}},
    {"browser_proxy_endpoint_mismatch", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","System proxy does not match the listener")}},
    {"browser_proxy_inactive", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","System proxy is off")}},
    {"tls_node_verification_disabled", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Tunnel certificate checks disabled")}},
    {"keepalive_retry", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Retrying keepalive")}},
    {"persistence_failed", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Could not save sign-in data")}},
    {"auth_detail_unavailable", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","No further sign-in details from the gateway")}},
    {"tls_peer_chain_leaf_only", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Server sent only the leaf certificate")}},
    {"tls_peer_self_signed", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Server sent a self-signed certificate")}},
    {"socks_dns_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","SOCKS5 name lookup failed")}},
    {"socks_destination_denied", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","SOCKS5 destination denied")}},
    {"socks_tunnel_node_unreachable", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","SOCKS5 tunnel node unreachable")}},
    {"socks_campus_dial_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","SOCKS5 campus connection failed")}},
    {"http_dns_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","HTTP proxy name lookup failed")}},
    {"http_destination_denied", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","HTTP proxy destination denied")}},
    {"http_tunnel_node_unreachable", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","HTTP proxy tunnel node unreachable")}},
    {"http_dial_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","HTTP proxy connection failed")}},
    {"tcp_tunnel_domain_denied", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Tunnel node denied a domain request")}},
    {"tcp_tunnel_ip_denied", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Tunnel node denied an IP request")}},
    {"tcp_tunnel_domain_denied_default_node", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Default tunnel node denied a domain request")}},
    {"tcp_tunnel_ip_denied_default_node", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Default tunnel node denied an IP request")}},
    {"campus_dns_unreachable", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Campus DNS unreachable")}},
    {"network_snapshot_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Could not read the original network after retries")}},
    {"campus_dns_unconfigured", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Campus DNS not configured")}},
    {"l3_dns_destination_unauthorized", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","No gateway grant for the DNS destination")}},
    {"setup_manifest_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Gateway information unavailable")}},
    {"setup_restore_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Could not restore sign-in")}},
    {"setup_authentication_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Sign-in did not complete")}},
    {"setup_resources_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Could not load campus resources")}},
    {"setup_node_probe_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Could not select a tunnel node")}},
    {"setup_ip_tunnel_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Could not establish the IP tunnel")}},
    {"anti_mitm_failed", {Notice, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Gateway identity check failed")}},
    {"tls_authentication_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Sign-in certificate check failed")}},
    {"tls_resources_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Resource certificate check failed")}},
    {"tls_node_probe_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Node certificate check failed")}},
    {"tls_ip_tunnel_failed", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Tunnel certificate check failed")}},
    {"tls_unknown_authority", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Unknown certificate authority")}},
    {"tls_hostname_mismatch", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Certificate name mismatch")}},
    {"tls_certificate_time_invalid", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Certificate outside its validity period")}},
    {"tls_certificate_invalid", {Failure, QT_TRANSLATE_NOOP("ConnectionDiagnostics","Invalid certificate")}},
};
}

ConnectionDiagnostics::ConnectionDiagnostics(CoreEngine *core, ConnectionSession *connection,
                                             NetworkPolicySession *policy, SystemProxySession *proxy, QObject *parent)
    : QObject(parent), engine(core), connection(connection), policy(policy), proxy(proxy)
{
    connect(connection, &ConnectionSession::historyCleared, this, [this] {
        progress.clear();
        warning.clear();
        firstFailure.clear();
        latestFailure.clear();
    });
    connect(core, &CoreEngine::sessionStarted, this, [this](const QString &id) {
        generation = id;
        clearRoute();
        confirmedModel = {};
        exitKnown = false;
        mode.clear();
        emit changed();
    });
    connect(core, &CoreEngine::finished, this, [this] {
        generation.clear();
        clearRoute();
        confirmedModel = {};
        exitKnown = false;
        mode.clear();
        emit changed();
    });
    connect(core, &CoreEngine::snapshotReady, this,
            [this](CoreEngine::Snapshot kind, const QString &id, const QJsonObject &snapshot,
                   CoreEngine::RequestStatus status) {
                if (kind != CoreEngine::Snapshot::Coexistence || generation.isEmpty() || id != generation)
                    return;
                const auto state = snapshot["coexistence"].toObject();
                const auto observed = state["mode"].toString();
                const bool known = status == CoreEngine::RequestStatus::Success &&
                            snapshot["schema_version"].toInteger() > 0 && state["active"].isBool() &&
                            state["tun"].isBool() &&
                            (!state["active"].toBool() || (state["available"].toBool() && !observed.isEmpty())) &&
                            (observed.isEmpty() || observed == "rule" || observed == "global" || observed == "direct");
                const auto nextMode = known ? observed : QString();
                const bool active = known && state["active"].toBool();
                const bool nextTun = known && state["tun"].toBool();
                if (exitKnown == known && mode == nextMode && clashActive == active && tun == nextTun)
                    return;
                exitKnown = known;
                mode = nextMode;
                clashActive = active;
                tun = nextTun;
                emit changed();
            });
    connect(connection, &ConnectionSession::diagnostic, this, [this](const QString &value) {
        const auto event = events.constFind(value);
        if (event == events.cend()) return;
        QString *target = &progress;
        if (event->kind == Notice) target = &warning;
        if (event->kind == Failure) {
            if (firstFailure.isEmpty()) firstFailure = value;
            target = &latestFailure;
        }
        const bool invalidateExit = value == "coexistence_refresh_failed" && exitKnown;
        if (*target == value && !invalidateExit) return;
        *target = value;
        if (invalidateExit) exitKnown = false;
        emit changed();
    });
    connect(core, &CoreEngine::routeDescribed, this,
        [this](const QString &id, quint64 request, const QJsonObject &result, CoreEngine::RequestStatus status) {
            if (id != generation || request != routeRequest || !routePending() || !routeAvailable()) return;
            routeStatus = status == CoreEngine::RequestStatus::Pending ? CoreEngine::RequestStatus::Failed : status;
            if (status == CoreEngine::RequestStatus::Success) route = result;
            emit changed();
        });
    connect(connection, &ConnectionSession::stateChanged, this, [this] {
        if (!routeAvailable()) clearRoute();
        emit changed();
    });
    connect(connection, &ConnectionSession::progressChanged, this, &ConnectionDiagnostics::changed);
    connect(connection, &ConnectionSession::observationsChanged, this, &ConnectionDiagnostics::changed);
    connect(policy, &NetworkPolicySession::changed, this, [this] {
        if (this->policy->isPolicyUpdating()) clearRoute();
        const bool current = !generation.isEmpty() && this->policy->currentGeneration() == generation;
        // A read in flight keeps the last confirmed display; errors and generation changes invalidate it.
        if (!current || this->policy->status() != CoreEngine::RequestStatus::Pending)
            confirmedModel = current && this->policy->status() == CoreEngine::RequestStatus::Success
                ? this->policy->model() : QJsonObject{};
        emit changed();
    });
    connect(proxy, &SystemProxySession::busyChanged, this, &ConnectionDiagnostics::changed);
    connect(proxy, &SystemProxySession::enabledChanged, this, &ConnectionDiagnostics::changed);
}

bool ConnectionDiagnostics::routeAvailable() const
{
    return engine && connection && !generation.isEmpty() && connection->state()==ConnectionState::Running;
}

void ConnectionDiagnostics::clearRoute()
{
    if (!routeStatus) return;
    routeStatus.reset();
    systemDnsRule.reset();
    route = {};
    emit changed();
}

void ConnectionDiagnostics::describeRoute(const QString &host, const QString &protocol, quint16 port)
{
    if (!routeAvailable() || routePending()) return;
    route = {};
    const auto target = host.trimmed();
    const auto name = canonicalProtectionName(target);
    if (!name && QHostAddress(target).isNull()) {
        routeStatus = CoreEngine::RequestStatus::Invalid;
        emit changed();
        return;
    }
    systemDnsRule = name ? connection->hasDnsRule(*name) : std::nullopt;
    routeStatus = CoreEngine::RequestStatus::Pending;
    const auto request = ++routeRequest;
    emit changed();
    engine->describeRoute(generation, request, name.value_or(target), protocol, port);
}

QString ConnectionDiagnostics::routeMessage() const
{
    if (!routeAvailable()) return tr("Connect to check the rules for a destination.");
    if (!routeStatus) return tr("Enter a hostname or IP address to see which rules match.");
    if (routePending()) return tr("Reading current rules…");
    if (*routeStatus == CoreEngine::RequestStatus::Invalid)
        return tr("Enter just the hostname or IP address. Set the port separately.");
    if (*routeStatus != CoreEngine::RequestStatus::Success)
        return tr("Current rules are unavailable. Try again after the connection settles.");
    return {};
}

QList<ConnectionDiagnostics::Field> ConnectionDiagnostics::routeFields() const
{
    if (!routeAvailable() || routeStatus != CoreEngine::RequestStatus::Success) return {};
    const auto grant = route["grant"].toString();
    const auto dns = route["dns"].toString();
    const auto protection = route["protection"].toString();
    const auto record = route["record"].toString();
    QString access;
    if (grant=="domain") access=tr("Domain matches this protocol and port");
    else if (grant=="ip") access=tr("IP matches this protocol and port");
    else if (grant=="binding") access=tr("An active DNS record matches a domain grant");
    else if (grant=="other_port") access=tr("Domain listed for another protocol or port");
    else if (grant=="broad") access=tr("Broad IP grant only. Capture depends on other rules.");
    else if (grant=="ipv6") access=tr("The campus tunnel only carries IPv4");
    else if (grant=="none") access=tr("No matching grant for this protocol and port");
    else access=tr("Unconfirmed");

    QString source;
    if (dns=="literal") source=tr("IP address supplied");
    else if (dns=="static") source=tr("Gateway address records");
    else if (dns=="gateway_rule") source=tr("Domain rule using campus DNS");
    else if (dns=="override") source=tr("Domain rule with a custom DNS server");
    else if (dns=="gateway") source=tr("Campus DNS");
    else if (dns=="original") source=tr("Protected by the original network");
    else if (dns=="unavailable") source=tr("Campus DNS disabled or unavailable");
    else source=tr("No dedicated campus DNS rule");

    QString path;
    if (protection=="original") path=tr("Original network protected");
    else if (protection=="sign_in") path=tr("Sign-in address on the original network");
    else if (grant=="ipv6" || grant=="none") path=tr("No campus route for this address");
    else if (systemDnsRule==false && (dns=="override" || dns=="gateway_rule"))
        path=tr("The domain rule applies when JustConnect receives the hostname");
    else if (grant=="domain" || grant=="binding" || grant=="ip") {
        if (dns=="unavailable" && record.isEmpty()) path=tr("A DNS answer is still needed");
        else if (usesLocalProxy()) path=tr("Campus via the local proxy if the app uses it");
        else path=tr("Campus if captured by JustConnect");
    } else if (protection=="campus") path=tr("Campus selected. Gateway permission is still required.");
    else path=tr("Insufficient evidence for a campus route");

    QList<Field> rows{{tr("Expected path"),path,{}},{tr("Gateway grant"),access,{}},{tr("DNS source"),source,{}}};
    if (dns!="literal") {
        QString system;
        if (usesLocalProxy()) system=tr("Unchanged in local proxy mode");
        else if (systemDnsRule==true) system=tr("A JustConnect rule covers this name");
        else if (systemDnsRule==false) system=tr("No dedicated JustConnect rule for this name");
        else system=tr("Unconfirmed");
        rows.append({tr("System DNS"),system,{}});
    }
    if (protection=="campus") rows.append({tr("Network protection"),tr("Campus selected for this destination"),{}});
    if (dns!="literal" && dns!="original") {
        QString evidence;
        if (record=="published") evidence=tr("One address published by the gateway");
        else if (record=="cache") evidence=tr("Cached campus DNS answer");
        else if (record=="binding") evidence=tr("Active system DNS answer");
        else if (record=="multiple") evidence=tr("Multiple addresses. IP rules can vary.");
        else evidence=tr("No current campus answer");
        rows.append({tr("Address evidence"),evidence,{}});
    }
    if (usesLocalProxy())
        rows.append({tr("Application"),dns=="literal" ? tr("Use the local proxy in your app.") :
            tr("Let the proxy resolve the hostname. In Firefox, enable “Proxy DNS when using SOCKS v5”."),{}});
    return rows;
}

bool ConnectionDiagnostics::usesLocalProxy() const
{
    return connection && connection->usesLocalProxy();
}

bool ConnectionDiagnostics::localProxyReady() const
{
    return connection && connection->localProxyReady();
}

QList<ConnectionDiagnostics::Field> ConnectionDiagnostics::maintenance() const
{
    static const QHash<QString, const char *> results{
        {"running", QT_TR_NOOP("In progress")}, {"succeeded", QT_TR_NOOP("Succeeded")},
        {"failed", QT_TR_NOOP("Failed")}, {"required", QT_TR_NOOP("Sign in again")},
        {"disabled", QT_TR_NOOP("Disabled")}, {"unavailable", QT_TR_NOOP("Unavailable")},
    };
    QList<Field> rows;
    if (!connection) return rows;
    const auto mode = connection->keepAliveOptions().mode;
    const QPair<QString, QString> stages[]{{"renewal",tr("Session renewal")},
        {"traffic",mode=="target" ? tr("Traffic keepalive (HTTP GET)") : mode=="off" ? tr("Traffic keepalive") : tr("Traffic keepalive (campus DNS)")},
        {"nodes",tr("Node maintenance")},{"tunnel",tr("Tunnel maintenance")}};
    for (const auto &[stage,label] : stages) {
        const auto observed = connection->observation(stage);
        if (observed.result.isEmpty()) continue;
        auto value = tr(results.value(observed.result, QT_TR_NOOP("Unknown")));
        if (observed.observedAt.isValid()) value += " · " + observed.observedAt.toLocalTime().toString(Qt::ISODate);
        if (stage=="traffic" && observed.result=="unavailable")
            value += tr("\nNo authorized probe resource or campus DNS is available. Check the target and gateway authorization.");
        rows.append({label, value});
    }
    return rows;
}

QList<ConnectionDiagnostics::Field> ConnectionDiagnostics::fields(bool forSharing) const
{
    const auto unknown = tr("Unknown");
    if (!connection || !policy || !proxy)
        return {};
    const auto appendEvents = [this](QList<Field> &rows) {
        const auto append = [&](const QString &name,const QString &code) {
            if (!code.isEmpty()) rows.append({name,tr(events.value(code).label),code});
        };
        const bool disconnected=connection->state()==ConnectionState::Disconnected;
        if (disconnected && (!progress.isEmpty() || !firstFailure.isEmpty() || !warning.isEmpty()))
            rows.append({tr("Current status"),tr("Disconnected")});
        if (connection->state()==ConnectionState::Failed || connection->state()==ConnectionState::Interrupted) {
            static const QHash<ConnectionError,const char *> reasons{
                {ConnectionError::TIMED_OUT,QT_TR_NOOP("Timed out")},
                {ConnectionError::NETWORK_FAILED,QT_TR_NOOP("Network connection failed")},
                {ConnectionError::CLIENT_FAILED,QT_TR_NOOP("Connection failed")},
                {ConnectionError::TLS_TRUST,QT_TR_NOOP("Certificate not trusted")},
                {ConnectionError::TLS_PROTOCOL,QT_TR_NOOP("TLS negotiation failed")},
                {ConnectionError::AUTHENTICATION_CHANGED,QT_TR_NOOP("Sign-in method changed")},
                {ConnectionError::AUTHENTICATION_UNSUPPORTED,QT_TR_NOOP("Unsupported sign-in step")},
                {ConnectionError::SESSION_INVALID,QT_TR_NOOP("Session expired")},
                {ConnectionError::CREDENTIALS_REQUIRED,QT_TR_NOOP("Sign-in required")},
                {ConnectionError::PERMISSION_DENIED,QT_TR_NOOP("Network permission denied")},
                {ConnectionError::BACKGROUND_HELPER_UNAVAILABLE,QT_TR_NOOP("Background helper unavailable")},
                {ConnectionError::LOCAL_PROXY_LISTEN,QT_TR_NOOP("SOCKS5 listener unavailable")},
                {ConnectionError::LOCAL_HTTP_LISTEN,QT_TR_NOOP("HTTP listener unavailable")},
                {ConnectionError::CORE_UNAVAILABLE,QT_TR_NOOP("Core unavailable")},
                {ConnectionError::INVALID_CONFIGURATION,QT_TR_NOOP("Invalid connection settings")},
            };
            rows.append({tr("Result"),connection->signInRejected() ? tr("Gateway did not accept sign-in")
                : tr(reasons.value(connection->error(),QT_TR_NOOP("Connection stopped")))});
        }
        append(tr("First failure"),firstFailure);
        if (firstFailure != latestFailure) append(tr("Latest failure"),latestFailure);
        append(disconnected ? tr("Last session step") : tr("Last step"),progress);
        append(tr("Latest notice"),warning);
    };
    const auto recoveryCode = forSharing ? connection->recoveryDiagnostic() : QString();
    const auto inactiveExit=connection->isActive() ? unknown : tr("Not active");
    const auto localEntry=[](const QString &socks,const QString &http) {
        return http.isEmpty() ? tr("SOCKS5 %1").arg(socks) : tr("SOCKS5 %1 · HTTP %2").arg(socks,http);
    };
    if (usesLocalProxy()) {
        const bool ready = localProxyReady();
        const auto proxyOptions = connection->proxyOptions();
        const auto entry = ready ? localEntry(proxyOptions.socksBind,proxyOptions.httpBind) : tr("Not active");
        QList<Field> result{{tr("Routing mode"),tr("Local proxy only")},{tr("Local entry"),entry}};
        if (connection->state() == ConnectionState::Stopping)
            result.append({tr("Current status"), tr("Disconnecting"), recoveryCode});
        appendEvents(result);
        result.append({tr("System capture"),tr("Off")});
        result.append({tr("Campus exit"),ready ? tr("Campus tunnel") : inactiveExit});
        result.append(maintenance());
        return result;
    }
    const auto model = confirmedModel;
    const bool confirmed = !generation.isEmpty() && policy->currentGeneration() == generation &&
                           model["schema_version"].toInteger() > 0;
    const auto resources = confirmed ? model["resources"].toObject() : QJsonObject();
    const auto listeners = resources["listeners"].toObject();
    const auto endpoint = [&](const QString &key) {
        if (!listeners.contains(key))
            return unknown;
        const auto value = listeners[key].toString();
        if (value.isEmpty())
            return tr("Off");
        const QUrl url("http://" + value);
        const QHostAddress address(url.host());
        if (!address.isLoopback() || !url.userInfo().isEmpty() || !url.path().isEmpty() || !url.query().isEmpty() ||
            !url.fragment().isEmpty() || url.port() < 1 || url.port() > 65535)
            return unknown;
        return QString::number(url.port());
    };
    const bool ready =
        connection->state() == ConnectionState::Running && connection->phase() == ConnectionPhase::CampusReady;
    const auto capture = connection->networkRecoveryFailed() ? tr("Recovery required")
                         : ready                             ? tr("Ready")
                         : connection->isActive()            ? tr("In progress")
                                                             : tr("Not active");
    QList<Field> result{{tr("Routing mode"),tr("Automatic routing")}};
    const auto conflict=connection->dnsConflictSource();
    if (!conflict.isEmpty()) result.append({tr("DNS conflict"),conflict});
    const bool restoring=proxy->isBusy() || (connection->phase()==ConnectionPhase::NetworkRestoring && connection->isActive());
    const auto recovery = connection->networkRecoveryFailed() ? tr("Retry network recovery")
                          : restoring ? tr("In progress")
                          : proxy->needsCleanup() ? tr("Browser proxy ownership retained")
                          : connection->phase() == ConnectionPhase::NetworkRestoring ? tr("Network recovery complete")
                          : tr("No pending browser restoration");
    const bool showRecoveryFirst=!conflict.isEmpty() || connection->networkRecoveryFailed() || restoring
        || (proxy->needsCleanup() && !ready);
    const auto afterConflict=result.size();
    appendEvents(result);
    result.append({tr("System capture"),capture});
    result.append({tr("Local entry"),connection->isActive()
        ? localEntry(endpoint("socks"),endpoint("http")) : tr("Not active")});
    QString dns = unknown;
    if (confirmed)
    {
        const QHostAddress server(resources["campus_dns"].toString());
        const auto campus = !resources["campus_dns_enabled"].toBool() ? tr("Off")
                            : server.isNull() ? unknown
                            : forSharing ? tr("Configured") : server.toString();
        dns = tr("campus %1 · %2 original scopes · %3 domain DNS rules")
                  .arg(campus)
                  .arg(model["dns_namespaces"].toArray().size())
                  .arg(resources["domain_dns_names"].toArray().size());
    }
    result.append({tr("DNS sources"),dns});
    const auto rules = confirmed ? tr("%1 IP rules · %2 domain patterns · %3 protected scopes · %4 overlaps")
                                       .arg(resources["ip_resources"].toArray().size())
                                       .arg(resources["domain_resources"].toObject().size())
                                       .arg(model["targets"].toArray().size())
                                       .arg(model["conflicts"].toArray().size())
                                 : unknown;
    result.append({tr("Routing policy"),rules});
    if (confirmed)
        result.append({tr("Campus exceptions"),tr("%1 addresses · %2 names")
                         .arg(policy->campusAddresses().size()).arg(policy->campusNames().size())});
    result.append({tr("Campus exit"),ready ? tr("Campus tunnel") : inactiveExit});
    const auto ordinary = !exitKnown    ? unknown
                          : clashActive ? tr("Clash %1 · TUN %2").arg(mode, tun ? tr("On") : tr("Off"))
                                        : tr("System routing");
    result.append({tr("Ordinary exit"),ordinary});
    result.insert(showRecoveryFirst ? afterConflict : result.size(),{tr("Recovery"),recovery,recoveryCode});
    result.append(maintenance());
    return result;
}

QString ConnectionDiagnostics::environment()
{
    return (ApplicationConstants::ApplicationName+" "+QCoreApplication::applicationVersion()).trimmed()
        +" · "+QSysInfo::prettyProductName()+" · "+QSysInfo::buildCpuArchitecture();
}

QString ConnectionDiagnostics::report() const
{
    QStringList lines{environment()};
    for (const auto &[label,value,code]:fields(true))
        lines.append(label+": "+value+(code.isEmpty() ? QString() : " · "+code));
    return lines.join('\n');
}
