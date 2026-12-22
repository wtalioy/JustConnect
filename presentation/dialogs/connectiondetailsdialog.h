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
signals:
    void networkProtectionRequested();
protected:
    void changeEvent(QEvent *event) override;
private:
    void setupUi();
    void updateDiagnostics();
    void updateRoute();
    void flushLog();

    std::unique_ptr<Ui::ConnectionDetailsDialog> ui;
    ConnectionDiagnostics *diagnostics;
    NetworkPolicySession *policy;
    QString summary;
    QJsonObject clashDestinations;
    ApplicationLogFile *logFile;
    QTimer logFlushTimer;
    QStringList logEntries;
    qsizetype pendingLines = 0;
};
