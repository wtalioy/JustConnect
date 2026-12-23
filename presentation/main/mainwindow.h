#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QSystemTrayIcon>
#include <QPointer>
#include <QTimer>

#include <optional>
#include "application/clashextension.h"
#include "presentation/main/mainwindowcoordinator.h"

namespace Ui
{
    class MainWindow;
}

class QActionGroup;
class ApplicationLogger;
class ApplicationLogFile;
class ConnectionUiController;
class ConnectionDetailsDialog;
class NetworkPolicyWindow;
class SettingWindow;
enum class ConnectionState;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(
        ApplicationLogger *logger,
        ApplicationLogFile *logFile,
        QWidget *parent = nullptr,
        MainWindowCoordinator::NetworkFactory networkFactory = nullptr
    );

    ~MainWindow() override;

public slots:
    void restoreWindow();
    void cleanUpWhenQuit();
    void gracefullyQuit();
    void endSystemSession();

signals:
    void shutdownSettled(bool success);

protected:
    void closeEvent(QCloseEvent *e) override;
    bool eventFilter(QObject *watched, QEvent *event) override;
    void changeEvent(QEvent *event) override;

private:
    void showApplicationPreferences();
    void setupTrayIcon();
    void updateConnectionState(ConnectionState state);
    void updateMaintenanceDetails();
    void showNotification(
        const QString &title,
        const QString &content,
        QSystemTrayIcon::MessageIcon icon = QSystemTrayIcon::MessageIcon::Information
    );

    void setupUpdates();
    void updateVersionInfo();
    void showUpdateFailure(const QString &reason);
    void showUpdateInformation(const QString &title,const QString &description);
#if defined(Q_OS_MACOS) || defined(Q_OS_WIN)
    bool showNativeUpdateInformation(const QString &title,const QString &description);
#endif
    void installUpdate(bool reconnect);

    void upgradeSettings();
    void setupConnectionMenu();
    void refreshConnectionMenu();
    QString connectionName() const;
    void updateConnectionSummary(const QString &name);
    void showConnectionSettings();
    bool isSavingConnection() const;
    void resetConnectionUi();
    void switchConnection(const QString &connectionId);
    std::optional<QString> requestConnectionName(const QString &initial,bool *reuseServer=nullptr);
    void createConnection();
    void renameCurrentConnection();
    void deleteCurrentConnection();

    void setupClashActions();
    void updateClashExport();
    void exportClashScript(bool copy);
    void changeClashScript(const QString &path, const std::optional<ClashExtension::Export> &prepared);
    void showClashFeedback(const char *message);

    Ui::MainWindow *ui;
    MainWindowCoordinator *coordinator;
    ConnectionSession *connectionSession;
    SystemProxySession *systemProxySession;
    ConnectionUiController *connectionUiController=nullptr;
    ConnectionDetailsDialog *details;
    SavedConnectionService *savedConnections;
    UpdateChecker *updateChecker;
    QString statusTitle, statusDetail;
    bool exitReady=false;
    bool viewsInitialized=false;
    bool reconnectAfterUpdate=false;

    QPointer<SettingWindow> settingWindow;
    QPointer<QDialog> preferencesWindow;
    QPointer<NetworkPolicyWindow> networkPolicyWindow;
    QSystemTrayIcon *trayIcon=nullptr;
    QMenu *trayConnectionMenu;
    QAction *trayConnectAction;
    QAction *trayShowAction;
    QAction *trayCloseAction;
    QAction *connectionActionsSeparator;
    QActionGroup *switchGroup;
    QAction *addConnectionAction;
    QAction *renameConnectionAction;
    QAction *deleteConnectionAction;

    QAction *copyClashScriptAction;
    QAction *importClashScriptAction;
    QAction *removeClashScriptAction;
    bool clashImportRunning = false;
    const char *clashHint = nullptr;
    QTimer clashHintTimer;
};

#endif //MAINWINDOW_H
