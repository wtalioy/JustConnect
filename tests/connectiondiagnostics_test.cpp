#include "application/connectionsession.h"
#include "application/networkpolicysession.h"
#include "application/systemproxysession.h"
#include "presentation/coordinators/connectiondiagnostics.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QThread>
#include <algorithm>
#include <iostream>
#include <stdexcept>

static void check(bool okay, const char *message)
{
    if (!okay)
        throw std::runtime_error(message);
}
class Engine final : public CoreEngine
{
  public:
    int starts = 0, reads = 0;
    bool failNetwork=false, holdStop=false;
    bool start(const ConnectionOptions &, Operation) override
    {
        emit sessionStarted(QString::number(++starts));
        return true;
    }
    void stop() override
    {
        if (!holdStop) emit finished(ConnectionError::NONE);
    }
    void respond(const QJsonObject &) override
    {
        emit responseAccepted();
    }
    void describeRoute(const QString &id, quint64 query, const QString &, const QString &, quint16) override {
        emit routeDescribed(id,query,{{"grant","unknown"},{"dns","override"},{"protection","none"}},RequestStatus::Success);
    }
    void readSnapshot(Snapshot kind, const QString &id) override
    {
        ++reads;
        if(kind==Snapshot::Network && failNetwork) {
            emit snapshotReady(kind,id,{},RequestStatus::Failed);return;
        }
        if (kind == Snapshot::Network)
            emit snapshotReady(kind, id,
                               {{"schema_version", 1},
                                {"network", QJsonObject{{"interfaces", QJsonArray{}}, {"routes", QJsonArray{}}}}},
                               RequestStatus::Success);
        else if (kind == Snapshot::Resources)
            emit snapshotReady(
                kind, id,
                {{"resources",
                  QJsonObject{{"ip_resources", QJsonArray{}},
                              {"domain_resources", QJsonObject{}},
                              {"dns_records", QJsonObject{}},
                              {"campus_dns", "192.0.2.53"},
                              {"campus_dns_enabled", true},
                              {"secret", "do-not-export"},
                              {"listeners", QJsonObject{{"http", "127.0.0.1:18080"},
                                                        {"socks", "user:do-not-export@127.0.0.1:18081"}}}}}},
                RequestStatus::Success);
    }
};
class Network final : public NetworkAccess
{
  public:
    PlatformOperationResult activation;
    bool holdRestore = false;
    std::optional<bool> hasDnsRule(const QString &name) const override { return name=="portal.example.edu"; }
    void prepare(const QUuid &id) override
    {
        emit prepared(id, {});
    }
    void activate(const QUuid &id, const ConnectionOptions &) override
    {
        emit ready(id, activation);
    }
    void stop(const QUuid &id) override
    {
        if (holdRestore) return;
        emit quiesced(id);
        emit stopped(id, {});
    }
};
class Proxy final : public SystemProxyBackend
{
  public:
    SystemProxyCheck check(const SystemProxyConfig &) override
    {
        return {};
    }
    PlatformOperationResult apply(const SystemProxyConfig &) override
    {
        return {};
    }
    PlatformOperationResult clear() override
    {
        return {};
    }
};
int main(int argc, char **argv)
try
{
    QCoreApplication app(argc, argv);
    app.setApplicationVersion("1.2.3-test");
    auto *engine = new Engine;
    auto *network = new Network;
    ConnectionSession connection(engine, nullptr, network);
    NetworkPolicySession policy(engine, [] { return DnsSnapshot{}; });
    SystemProxySession proxy(std::make_unique<Proxy>());
    ConnectionDiagnostics diagnostics(engine, &connection, &policy, &proxy);
    check(diagnostics.report().contains("Unknown") && engine->reads == 0,
          "unknown diagnostics must not imply readiness or start probes");
    check(connection.start({}, {}), "start the diagnostic session");
    emit engine->connectionEstablished();
    QElapsedTimer elapsed;
    elapsed.start();
    while (policy.isBusy() && elapsed.elapsed() < 5000)
    {
        app.processEvents();
        QThread::msleep(1);
    }
    check(policy.status() == CoreEngine::RequestStatus::Success, "confirm the actual shared policy model");
    auto report = diagnostics.report();
    check(report.contains("System capture: Ready") && report.contains("SOCKS5 Unknown · HTTP 18080") &&
              report.contains("campus Configured") && !report.contains("192.0.2.53") && report.contains("Routing policy:") &&
              report.startsWith("JustConnect 1.2.3-test") && report.contains(QSysInfo::buildCpuArchitecture())
              && report.contains(QSysInfo::prettyProductName()) && report.contains("Routing mode: Automatic routing") &&
              !report.contains("do-not-export"),
          "diagnostics must show confirmed ports, DNS and policy while excluding credentials and unrecognized fields");
    QStringList visible{ConnectionDiagnostics::environment()};
    for (const auto &field:diagnostics.fields()) visible.append(field.label+": "+field.value);
    check(visible.join('\n').contains("campus 192.0.2.53") && visible.join('\n').replace("192.0.2.53","Configured")==report,
        "only the local view contains the actual campus DNS server");
    const auto confirmedFields=diagnostics.fields();
    diagnostics.describeRoute("Portal.Example.EDU.", "tcp", 443);
    check(diagnostics.routeFields().at(3).value.contains("covers this name"),
          "use the canonical destination name to match confirmed system DNS");
    diagnostics.describeRoute("unpublished.example.edu", "tcp", 443);
    const auto rule=diagnostics.routeFields();
    check(rule.at(0).value.contains("receives the hostname") && rule.at(2).value.contains("custom DNS")
        && rule.at(3).value.contains("No dedicated") && diagnostics.report()==report,
        "a configured resolver is not evidence of a system rule and is omitted from sharing");
    check(policy.refresh() && policy.status()==CoreEngine::RequestStatus::Pending && policy.model().isEmpty()
        && diagnostics.fields()==confirmedFields,
        "an in-flight read retains confirmed display rows without publishing an incomplete policy model");
    const auto settle=[&] {
        QElapsedTimer timer;timer.start();
        while(policy.isBusy() && timer.elapsed()<5000){app.processEvents();QThread::msleep(1);}
        check(!policy.isBusy(),"bounded diagnostic refresh");
    };
    settle();check(diagnostics.fields()==confirmedFields,"an unchanged refresh does not change visible text or row count");
    engine->failNetwork=true;check(policy.refresh(),"request failed-read regression");settle();
    const auto failedRead=diagnostics.fields();
    check(!diagnostics.report().contains("HTTP 18080") && !diagnostics.report().contains("campus Configured")
        && std::none_of(failedRead.begin(),failedRead.end(),[](const auto &row){ return row.value.contains("192.0.2.53"); }),
        "a failed read immediately invalidates previously confirmed display data");
    engine->failNetwork=false;check(policy.refresh(),"retry the failed read");settle();
    check(diagnostics.fields()==confirmedFields,"a successful retry restores confirmed display rows");
    const auto observation = [](const QString &mode) {
        return QJsonObject{
            {"schema_version", 1},
            {"coexistence",
             QJsonObject{
                 {"active", true}, {"available", true}, {"tun", true}, {"mode", mode}, {"secret", "do-not-export"}}}};
    };
    emit engine->snapshotReady(CoreEngine::Snapshot::Coexistence, "1", observation("rule"),
                               CoreEngine::RequestStatus::Success);
    check(diagnostics.report().contains("Clash rule · TUN On"),
          "a confirmed coexistence observation must explain the ordinary exit");
    int changes = 0;
    const auto counted = QObject::connect(&diagnostics, &ConnectionDiagnostics::changed, [&] { ++changes; });
    emit engine->snapshotReady(CoreEngine::Snapshot::Coexistence, "1", observation("rule"),
                               CoreEngine::RequestStatus::Success);
    QObject::disconnect(counted);
    check(changes == 0, "an identical coexistence snapshot does not schedule another diagnostics render");
    emit engine->snapshotReady(CoreEngine::Snapshot::Coexistence, "old", observation("global"),
                               CoreEngine::RequestStatus::Success);
    check(diagnostics.report().contains("Clash rule"), "a late observation cannot overwrite the current generation");
    emit engine->snapshotReady(CoreEngine::Snapshot::Coexistence, "1", observation(""),
                               CoreEngine::RequestStatus::Success);
    check(diagnostics.report().contains("Ordinary exit: Unknown"),
          "an incomplete active observation cannot confirm an exit");
    emit engine->snapshotReady(CoreEngine::Snapshot::Coexistence, "1", observation("rule"),
                               CoreEngine::RequestStatus::Success);
    emit connection.diagnostic("coexistence_refresh_failed");
    check(diagnostics.report().contains("Ordinary exit: Unknown"),
          "failed observation cannot retain a confirmed exit claim");
    emit connection.diagnostic("user:do-not-export");
    check(!diagnostics.report().contains("do-not-export"), "unstructured messages cannot enter the diagnostic export");
    const auto reads = engine->reads;
    for (int i = 0; i < 20; ++i)
        diagnostics.report();
    check(engine->reads == reads, "rendering diagnostics must not create network reads or polling");
    network->holdRestore = true;
    connection.stop();
    report = diagnostics.report();
    check(report.contains("network=restore core=active elapsed_ms=") && engine->reads == reads,
          "a report during teardown describes the wait without querying the network");
    emit network->stopped(connection.currentAttempt(), {PlatformOperationResult::Status::TimedOut, "private-scope", true});
    report = diagnostics.report();
    check(report.contains("network=retry_required.timed_out") && !report.contains("private-scope"),
          "restoration failure exposes the retry state without private platform detail");
    network->holdRestore = false;
    connection.stop();
    report = diagnostics.report();
    check(!report.contains("retry_required") && !report.contains("elapsed_ms="), "confirmed recovery clears the wait");
    check(diagnostics.routeFields().isEmpty() && !connection.hasDnsRule("portal.example.edu"),
        "a disconnected profile cannot report old DNS ownership");
    check(report.contains("System capture: Not active") && !report.contains("HTTP 18080"),
          "disconnect clears stale entry and policy evidence");
    network->activation={PlatformOperationResult::Status::Unsupported, "internal.campus.test", false, false,
                         PlatformOperationResult::DnsConflict::GlobalSearch};
    check(connection.start({}, {}),"start automatic routing with a conflicting DNS scope");
    emit engine->connectionEstablished();
    report=diagnostics.report();
    check(report.contains("DNS conflict: Windows global DNS search list") && report.contains("Recovery: Network recovery complete")
        && !report.contains("internal.campus.test"),"report the DNS source category and confirmed cleanup without the suffix");
    const auto summary=report.section('\n',1,5);
    check(summary.contains("DNS conflict:") && summary.contains("Recovery:") && summary.contains("Result:"),
          "the failure and recovery result precede unavailable network information");
    network->activation={};
    check(connection.start({}, {}) && !diagnostics.report().contains("HTTP 18080") && !diagnostics.report().contains("DNS conflict"),
        "a new generation cannot borrow a previous connection's display snapshot");
    emit engine->connectionEstablished();
    emit engine->diagnostic("campus_dns_unreachable");
    emit engine->diagnostic("network_snapshot_failed");
    emit network->restartRequired(connection.currentAttempt(), "private-scope");
    report = diagnostics.report();
    check(!connection.isActive() && report.contains("Result: Network connection failed")
        && report.contains("First failure: Campus DNS unreachable")
        && report.contains("Latest failure: Could not read the original network after retries · network_snapshot_failed")
        && report.contains("Recovery: Network recovery complete") && !report.contains("private-scope"),
        "with reconnect disabled, report the final network read failure separately from earlier DNS failures");
    ConnectionOptions localOptions;
    localOptions.routingMode=RoutingMode::LocalProxy;
    localOptions.proxy.socksBind="127.0.0.1:11080";
    localOptions.proxy.httpBind="127.0.0.1:11081";
    check(connection.start(localOptions,{}),"start a local proxy session");
    emit engine->connectionEstablished();
    report=diagnostics.report();
    check(report.contains("Routing mode: Local proxy only")
        && report.contains("Local entry: SOCKS5 127.0.0.1:11080 · HTTP 127.0.0.1:11081")
        && report.contains("Campus exit: Campus tunnel") && report.contains("System capture: Off")
        && !report.contains("Clash"),
        "local proxy diagnostics name both entry points beside Local entry while the session runs");
    emit connection.diagnostic("tcp_tunnel_domain_denied_default_node");
    check(diagnostics.report().contains("First failure: Default tunnel node denied a domain request · tcp_tunnel_domain_denied_default_node"),
          "copied diagnostics identify a node refusal after a domain grant used the default node");
    emit connection.diagnostic("setup_restore_failed");
    check(diagnostics.report().contains("Latest failure: Could not restore sign-in · setup_restore_failed"),
          "copied diagnostics identify a failed setup stage");
    emit connection.diagnostic("tls_hostname_mismatch");
    emit connection.diagnostic("transport_connected");
    emit connection.diagnostic("persistence_failed");
    emit connection.diagnostic("user:do-not-export");
    engine->holdStop=true;
    connection.stop();
    const auto stopping=diagnostics.fields();
    check(stopping.contains({"Current status","Disconnecting",{}})
        && diagnostics.report().contains("Current status: Disconnecting · network=released core=stopping elapsed_ms="),
        "the local overview and log identify a pending stop even after tunnel establishment");
    engine->holdStop=false;
    emit engine->finished(ConnectionError::NONE);
    report=diagnostics.report();
    check(report.contains("First failure: Default tunnel node") && report.contains("Latest failure: Certificate name mismatch")
        && report.contains("Last session step: Tunnel established · transport_connected") && report.contains("Latest notice: Could not save sign-in data")
        && !report.contains("do-not-export") && !report.contains("setup_restore_failed"),
        "unknown data, progress, notices and teardown preserve both the first failure and the most recent one");
    check(report.contains("Local entry: Not active") && report.contains("Campus exit: Not active")
        && report.contains("Current status: Disconnected") && !report.contains("Disconnecting")
        && !report.contains("elapsed_ms=") && !report.contains("11080"),
        "disconnection is explicit even if the last step was tunnel establishment");
    localOptions.proxy.httpBind.clear();
    check(connection.start(localOptions,{}),"start SOCKS only");
    emit engine->connectionEstablished();
    check(diagnostics.localProxyReady() && connection.proxyOptions().httpBind.isEmpty() && !diagnostics.report().contains("HTTP")
        && !diagnostics.report().contains("Disconnected")
        && !diagnostics.report().contains("failure:") && !diagnostics.report().contains("persistence_failed")
        && diagnostics.report().contains("SOCKS5 127.0.0.1:11080"),"disabled HTTP has no URL or usage example");
    emit engine->observation("renewal","failed",QDateTime::currentDateTimeUtc());
    emit engine->diagnostic("setup_resources_failed");
    connection.selectProfile(RoutingMode::Automatic);
    check(connection.localProxyReady(),"profile selection cannot discard an active session");
    emit engine->finished(ConnectionError::CLIENT_FAILED);
    check(diagnostics.report().contains("setup_resources_failed") && connection.state()==ConnectionState::Interrupted,
        "the last failure remains visible on its own profile");
    connection.selectProfile(RoutingMode::Automatic);
    emit engine->diagnostic("setup_restore_failed");
    report=diagnostics.report();
    check(connection.state()==ConnectionState::Disconnected && connection.observation("renewal").result.isEmpty()
        && !report.contains("setup_") && !report.contains("Local proxy only") && !report.contains("11080")
        && report.contains("System capture: Not active"),"selecting an idle profile clears all previous session evidence");
    const QJsonObject request{{"generation","7"},{"request_id","8"},
        {"challenge",QJsonObject{{"kind","oauth2"},{"login_url","https://private.invalid/"}}}};
    check(connection.start(localOptions,{}),"start a web sign-in attempt");
    emit engine->observation("authentication","running",QDateTime::currentDateTimeUtc());
    emit engine->authenticationRequired(request);
    check(diagnostics.report().contains("Sign-in page requested"),"a requested page has not yet loaded");
    connection.submitResponse(CoreEngine::responseFor(request,{{"action","submit"},{"callback_url","https://private.invalid/?code=do-not-export"}}));
    emit engine->diagnostic("setup_authentication_failed");
    emit engine->finished(ConnectionError::TIMED_OUT);
    report=diagnostics.report();
    check(report.contains("Web result submitted") && report.contains("Result: Timed out") && !report.contains("private.invalid")
        && !report.contains("do-not-export") && !report.contains("confirmed sign-in") && connection.signInUnconfirmed(),
        "submitting a browser result does not establish gateway acceptance and never exposes callback details");
    check(connection.start(localOptions,{}),"retry and cancel a web sign-in attempt");
    emit engine->authenticationRequired(request);
    connection.submitResponse(CoreEngine::responseFor(request,{{"action","cancel"}}));
    report=diagnostics.report();
    check(!connection.isActive() && report.contains("Sign-in cancelled") && !report.contains("Timed out"),
        "cancelling a prompt is distinct from gateway failure or timeout");
    check(connection.start(localOptions,{}),"start a successful sign-in followed by a resource failure");
    emit engine->observation("authentication","succeeded",QDateTime::currentDateTimeUtc());
    emit engine->diagnostic("setup_resources_failed");
    emit engine->finished(ConnectionError::CLIENT_FAILED);
    report=diagnostics.report();
    check(!connection.signInUnconfirmed() && report.contains("Gateway confirmed sign-in") && report.contains("setup_resources_failed"),
        "a later resource failure preserves the confirmed sign-in");
    std::cout << "PASS: current-generation diagnostic evidence, redaction, failed observation and passive rendering\n";
    return 0;
}
catch (const std::exception &error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
