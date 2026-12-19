#include "applicationshutdown.h"

#include "connectionsession.h"
#include "systemproxysession.h"
#include <QDebug>

ApplicationShutdown::ApplicationShutdown(ConnectionSession *connection, SystemProxySession *proxy,
    std::function<QString()> pendingWork, QObject *parent, int timeoutMs)
    : QObject(parent), connection(connection), proxy(proxy), pendingWork(std::move(pendingWork)), timeoutMs(timeoutMs)
{
    connect(connection,&ConnectionSession::finished,this,[this] {
        if (active) nextCheck.start(0);
        else if (!complete) this->proxy->disable();
    });
    connect(connection,&ConnectionSession::stateChanged,this,[this](ConnectionState state) {
        if (state==ConnectionState::Reconnecting && !active && !complete) this->proxy->disable();
    });
    connect(proxy, &SystemProxySession::busyChanged, this, [this](bool busy) {
        if (active && !busy) nextCheck.start(0);
    });
    nextCheck.setSingleShot(true);
    nextCheck.setTimerType(Qt::PreciseTimer);
    connect(&nextCheck, &QTimer::timeout, this, &ApplicationShutdown::advance);
}

void ApplicationShutdown::request()
{
    if (active || complete) return;
    active = true;
    coreStopRequested = false;
    connection->blockNewConnections();
    elapsed.start();
    proxy->disable();
    advance();
}

void ApplicationShutdown::advance()
{
    if (!active) return;
    const bool timedOut = elapsed.elapsed() >= timeoutMs;
    if (!coreStopRequested && (!proxy->isBusy() || timedOut)) {
        coreStopRequested = true;
        connection->stop();
    }
    const bool waitingForSignal = proxy->isBusy() || connection->isActive();
    const auto work = pendingWork && (!waitingForSignal || timedOut) ? pendingWork() : QString{};
    const bool pending = waitingForSignal || !work.isEmpty();
    if (!timedOut && pending) {
        // Only background work without a completion signal needs periodic checks.
        const int remaining = qMax(0, timeoutMs - int(elapsed.elapsed()));
        nextCheck.start(waitingForSignal ? remaining : qMin(remaining, 100));
        return;
    }
    nextCheck.stop();
    active = false;
    if (pending || proxy->needsCleanup()) {
        const auto code = pending ? QStringLiteral("shutdown_timeout") : QStringLiteral("shutdown_proxy_unrestored");
        qWarning().noquote() << code << "shutdown_ms=" + QString::number(elapsed.elapsed())
                             << "proxy=" + proxy->operationName() << "proxy_unrestored=" + QString::number(proxy->needsCleanup())
                             << "session_active=" + QString::number(connection->isActive()) << connection->recoveryDiagnostic()
                             << "pending_work=" + (work.isEmpty() ? QStringLiteral("none") : work);
        emit failed(code);
        return;
    }
    complete = true;
    emit ready();
}
