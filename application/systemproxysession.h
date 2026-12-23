#ifndef SYSTEMPROXYSESSION_H
#define SYSTEMPROXYSESSION_H

#include <memory>

#include <QElapsedTimer>
#include <QFutureWatcher>
#include <QObject>

#include "systemproxybackend.h"

class SystemProxySession : public QObject
{
Q_OBJECT

public:
    enum class Operation { None, Inspect, Enable, Disable };
    Q_ENUM(Operation)

    explicit SystemProxySession(std::unique_ptr<SystemProxyBackend> backend, QObject *parent = nullptr);
    ~SystemProxySession() override;

    bool inspect();
    bool handoff(const SystemProxyConfig &config);
    bool disable();
    bool isEnabled() const;
    bool isBusy() const;
    QString operationName() const;
    bool needsCleanup() const;

signals:
    void enabledChanged(bool enabled);
    void busyChanged(bool busy);
    void inspectionFinished(const SystemProxyCheck &check);
    void operationFinished(bool enabled, const PlatformOperationResult &result);

private:
    struct OperationResult
    {
        Operation operation;
        SystemProxyCheck check;
        PlatformOperationResult result;
    };

    bool startOperation(Operation operation, const SystemProxyConfig &config = {});
    void handleOperationFinished();

    std::unique_ptr<SystemProxyBackend> backend;
    QFutureWatcher<OperationResult> operationWatcher;
    QElapsedTimer operationTime;
    Operation currentOperation = Operation::None;
    bool enabled = false;
    bool uncertain = false;
    bool restoreRequested = false;
    void updateState(Operation operation, const PlatformOperationResult &result);
};

#endif // SYSTEMPROXYSESSION_H
