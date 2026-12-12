#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QSystemTrayIcon>
#include <QCloseEvent>
#include <QSettings>
#include <QPointer>
#include <QTimer>

#include <optional>
#include "application/clashextension.h"
#include "application/connectionsession.h"
#include "application/savedconnectionservice.h"
#include "application/systemproxysession.h"
#include "presentation/dialogs/settingwindow/settingwindow.h"
#include "presentation/coordinators/authdialogcoordinator.h"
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
class UpdateChecker;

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
    bool exitReady=false;
    bool viewsInitialized=false;
    void upgradeSettings();
    void showApplicationPreferences();
    void showConnectionSettings();


    void resetConnectionUi();

    void updateConnectionState(ConnectionState state);
    void updateMaintenanceDetails();

    QString connectionName() const;
    void updateConnectionSummary();

    void showNotification(
        const QString &title,
        const QString &content,
        QSystemTrayIcon::MessageIcon icon = QSystemTrayIcon::MessageIcon::Information
    );

    void updateVersionInfo();
    void showUpdateInformation(const QString &title,const QString &description);
#if defined(Q_OS_MACOS) || defined(Q_OS_WIN)
    bool showNativeUpdateInformation(const QString &title,const QString &description);
#endif
    void installUpdate(bool reconnect);

    void setupTrayIcon();

    void setupConnectionMenu();

    void refreshConnectionMenu();
    void updateClashExport();
    void exportClashScript(bool copy);
    void changeClashScript(const QString &path, const std::optional<ClashExtension::Export> &prepared);
    void showClashFeedback(const char *message);

    bool switchConnection(const QString &connectionId);

    void createConnection();

    void renameCurrentConnection();

    void deleteCurrentConnection();

    Ui::MainWindow *ui;
    QSystemTrayIcon *trayIcon;
    QMenu *trayConnectionMenu;
    QAction *trayConnectAction;
    QAction *trayShowAction;
    QAction *trayCloseAction;
    QAction *connectionActionsSeparator;
    QActionGroup *switchGroup;
    QActionGroup *traySwitchGroup;
    QAction *addConnectionAction;
    QAction *copyClashScriptAction;
    QAction *importClashScriptAction;
    QAction *removeClashScriptAction;
    bool clashImportRunning = false;
    const char *clashHint = nullptr;
    QTimer clashHintTimer;
    QAction *renameConnectionAction;
    QAction *deleteConnectionAction;
    ConnectionSession *connectionSession = nullptr;
    SystemProxySession *systemProxySession = nullptr;
    AuthDialogCoordinator *authenticationDialogs = nullptr;
    ConnectionUiController *connectionUiController=nullptr;
    MainWindowCoordinator *coordinator;
    ConnectionDetailsDialog *details;
    UpdateChecker *updateChecker;
    bool reconnectAfterUpdate = false;
    QSettings *settings;
    SavedConnectionService *savedConnections;
    QString currentConnectionId;
    QString statusTitle, statusDetail;

    QPointer<SettingWindow> settingWindow;
    QPointer<QDialog> preferencesWindow;
    QPointer<NetworkPolicyWindow> networkPolicyWindow;

};

#endif //MAINWINDOW_H
