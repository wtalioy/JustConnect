#pragma once

#include <QDialog>
#include <QJsonObject>
#include <QStringList>
#include <QTimer>
#include <memory>

class ApplicationLogFile;
class ApplicationLogger;
class ConnectionDiagnostics;
class NetworkPolicySession;
class QMenu;
namespace Ui { class ConnectionDetailsDialog; }

class ConnectionDetailsDialog final : public QDialog {
    Q_OBJECT
public:
    ConnectionDetailsDialog(ConnectionDiagnostics *diagnostics, NetworkPolicySession *policy,
        ApplicationLogger *logger, ApplicationLogFile *logFile, QWidget *parent);
    ~ConnectionDetailsDialog() override;
    void openDetails();
    void openLogFile();
    void resetLog();
    void setClashDestinations(const QJsonObject &destinations);
    void setConnectionSummary(const QString &summary);
    void setConnectionStatus(const QString &status);
signals:
    void networkProtectionRequested();
protected:
    void changeEvent(QEvent *event) override;
private:
    void setupUi();
    void updateDiagnostics();
    void updateRoute();
    void flushLog();
    void clearLog();

    std::unique_ptr<Ui::ConnectionDetailsDialog> ui;
    ConnectionDiagnostics *diagnostics;
    NetworkPolicySession *policy;
    QString summary, status;
    QMenu *copyMenu = nullptr;
    QJsonObject clashDestinations;
    ApplicationLogFile *logFile;
    QTimer logFlushTimer;
    QStringList pendingLogEntries;
};
