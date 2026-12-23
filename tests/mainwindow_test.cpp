#include <algorithm>
#include <atomic>
#include "presentation/browser/signinbrowser.h"
#include "presentation/presentationhelpers.h"
#include "presentation/coordinators/connectiondiagnostics.h"
#include "presentation/coordinators/controllerselectioncoordinator.h"
#include "presentation/main/mainwindow.h"
#include "presentation/coordinators/authdialogcoordinator.h"
#include "presentation/dialogs/settingwindow/settingwindow.h"
#include "application/connectionsession.h"
#include "application/savedconnectionservice.h"
#include "presentation/i18n/applicationlanguage.h"
#include "presentation/dialogs/loginwindow/loginwindow.h"
#include "presentation/dialogs/graphcaptchawindow/graphcaptchawindow.h"
#include "presentation/dialogs/ssologinwebview/ssologinwebview.h"
#include "presentation/dialogs/networkpolicywindow.h"
#include "presentation/dialogs/connectiondetailsdialog.h"
#include "application/networkpolicysession.h"
#include "application/systemproxysession.h"
#include "application/applicationlogger.h"
#include "application/defaultsettings.h"
#include "application/clashextension.h"
#include "tests/credentialstorefixture.h"
#include "tests/uiwait.h"
#include "presentation/widgets/serversettingswidget.h"
#include "infrastructure/process/terminationrequests.h"
#include "infrastructure/logging/applicationlogfile.h"
#include "infrastructure/settings/savedconnectionstore.h"
#include "infrastructure/update/updatechecker.h"
#include "infrastructure/update/updateinstaller.h"
#ifdef Q_OS_WIN
#include <windows.h>
#endif

#include <QApplication>
#include <QAction>
#include <QAccessible>
#include <QActionGroup>
#include <QMenu>
#include <QDir>
#include <QEvent>
#include <QElapsedTimer>
#include <QKeySequence>
#include <QComboBox>
#include <QSpinBox>
#include <QClipboard>
#include <QDialogButtonBox>
#include <QPushButton>
#include <QPlainTextEdit>
#include <QTextEdit>
#include <QTextBlock>
#include <QTabWidget>
#include <QTreeWidget>
#include <QStackedWidget>
#include <QScrollArea>
#include <QScrollBar>
#include <QSemaphore>
#include <QToolButton>
#include <QTcpServer>
#include <QLabel>
#include <QLayout>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTimer>
#include <QThread>
#include <QProcess>
#include <QBuffer>
#include <QCheckBox>
#include <QLineEdit>
#include <QKeyEvent>
#include <QTcpSocket>
#include <QStyleHints>
#include <QSysInfo>
#include <QStyle>
#include <QStyleOption>
#include <QLocale>
#include <QNetworkReply>
#include <QMessageBox>
#include <QFile>
#ifdef Q_OS_UNIX
#include <unistd.h>
#endif
#include <QUuid>
#include <cstdlib>
#include <iostream>

using PresentationHelpers::PromptDialog;

static void check(bool ok,const char *message) {
    if (!ok) {std::cerr << message << '\n';std::exit(1);}
}

#ifdef Q_OS_MACOS
bool acknowledgeMacUpdateInformation();
bool macUpdateInformationIsOpen();
#elif defined(Q_OS_WIN)
bool acknowledgeWindowsUpdateInformation(HWND owner, const QString &title, const QString &description);
#endif

static void acknowledgeUpdateInformation(QWidget &owner,const QString &title,const QString &description)
{
    bool acknowledged=false;
    UiWait::until(__FILE__,__LINE__,[&] {
        if (acknowledged) return true;
#ifdef Q_OS_MACOS
        acknowledged=acknowledgeMacUpdateInformation();
#elif defined(Q_OS_WIN)
        acknowledged=acknowledgeWindowsUpdateInformation(reinterpret_cast<HWND>(owner.winId()),QStringLiteral("JustConnect"),description);
#else
        auto *dialog=qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
        if (!dialog) return false;
        check(dialog->parentWidget()==&owner && dialog->windowTitle()==title && dialog->text()==description
            && dialog->standardButtons()==QMessageBox::Ok,"the desktop message box presents the update result");
        dialog->button(QMessageBox::Ok)->click();
        acknowledged=true;
#endif
        return acknowledged;
    });
#ifdef Q_OS_MACOS
    UiWait::until(__FILE__,__LINE__,[] { return !macUpdateInformationIsOpen(); });
#endif
}

static void updateNotices(MainWindow &window)
{
    using Result = UpdateChecker::CheckResult;
    using Mode = UpdateChecker::CheckMode;
    auto *checker=window.findChild<UpdateChecker *>();
    check(checker,"the main window exposes its update checker");
    const auto version=QApplication::applicationVersion();
    QApplication::setApplicationVersion("0.0.2");
    emit checker->checkFinished(Result::UpdateAvailable,Mode::Automatic,"0.0.3");
    auto *update=qobject_cast<PromptDialog *>(QApplication::activeModalWidget());
    check(update && update->tone()==PromptDialog::Tone::Update
        && update->text().contains("0.0.3") && update->text().contains("0.0.2")
        && update->primaryButton()->text()=="Open release page" && update->primaryButton()->isDefault()
        && update->dismissButton() && update->text().contains(QSysInfo::prettyProductName())
        && update->text().contains("In-app updates require"),
        "the update describes both versions, the installation requirement and the release page");
    update->dismissButton()->click();

    emit checker->checkFinished(Result::InstallableUpdate,Mode::Manual,"0.0.3");
    auto *idle=qobject_cast<PromptDialog *>(QApplication::activeModalWidget());
    check(idle && idle->text().contains("reopen disconnected") && idle->primaryButton()->text()=="Install update"
        && idle->dismissButton()->text()=="Later","an installable offer distinguishes the disconnected startup policy");
    idle->dismissButton()->click();

    emit checker->checkFinished(Result::UpToDate,Mode::Automatic,"0.0.2");
    emit checker->checkFinished(Result::ReleaseInfo,Mode::Automatic,"0.0.2");
    emit checker->checkFinished(Result::Failed,Mode::Automatic,{});
    check(!QApplication::activeModalWidget(),"background checks leave non-updates quiet");
    emit checker->checkFinished(Result::UpToDate,Mode::Manual,"0.0.2");
    acknowledgeUpdateInformation(window,"You’re up to date!","JustConnect 0.0.2 is the latest stable release.");

    QApplication::setApplicationVersion("8961409-nightly");
    emit checker->checkFinished(Result::ReleaseInfo,Mode::Manual,"0.0.2");
    auto *preview=qobject_cast<PromptDialog *>(QApplication::activeModalWidget());
    check(preview && preview->accessibleName()=="Latest stable release"
        && preview->text().contains("You’re using JustConnect 8961409-nightly. The latest stable release is 0.0.2.")
        && preview->text().contains("manual download") && preview->primaryButton()->text()=="Open release page",
        "an unordered preview offers a manual download without claiming the stable version is newer");
    const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
    if (!report.isEmpty()) check(preview->grab().save(QDir(report).filePath("update-preview.png")),"capture the preview download prompt");
    preview->dismissButton()->click();
    QApplication::setApplicationVersion(version);

    window.findChild<QAction *>("checkUpdateAction")->trigger();
    auto *reply=checker->findChild<QNetworkReply *>();
    check(reply,"the manual update action initiates a check");
    reply->abort();
    auto *failure=qobject_cast<PromptDialog *>(QApplication::activeModalWidget());
    check(failure && failure->tone()==PromptDialog::Tone::Warning && failure->accessibleName()=="Could not check for updates"
        && failure->primaryButton()->text()=="OK" && !failure->dismissButton(),"the failed check has one acknowledgment");
    failure->primaryButton()->click();
}

class RecoveryNetwork : public NetworkAccess {
public:
    QUuid attempt;
    void prepare(const QUuid &id) override {attempt=id;}
    void activate(const QUuid &,const ConnectionOptions &) override {}
    void stop(const QUuid &) override {}
};
static QString copyConnectionLog(QDialog *details)
{
    auto *tabs=details->findChild<QTabWidget *>("detailsTabs");
    auto *previous=tabs->currentWidget();
    tabs->setCurrentWidget(details->findChild<QWidget *>("logsTab"));
    details->findChild<QPushButton *>("copyLogPushButton")->click();
    tabs->setCurrentWidget(previous);
    return QApplication::clipboard()->text();
}

static void recoveryStatus(ApplicationLogger &logger,ApplicationLogFile &log) {
    MainWindow window(&logger,&log,nullptr,[](CoreEngine *,NetworkPolicySession *) -> NetworkAccess * {return new RecoveryNetwork;});
    auto *session=window.findChild<ConnectionSession *>();auto *network=static_cast<RecoveryNetwork *>(session->findChild<NetworkAccess *>());
    auto *indicator=window.findChild<QWidget *>("statusIndicator");
    const auto idle=indicator->grab().toImage();
    check(session->start({},{}),"start isolated network recovery presentation");
    const auto preparing=indicator->grab().toImage();
    emit network->prepared(network->attempt,{PlatformOperationResult::Status::Failed,"fixture preparation failure",false});
    emit network->stopped(network->attempt,{PlatformOperationResult::Status::TimedOut,"fixture recovery timeout",true});
    auto *title=window.findChild<QLabel *>("statusTitleLabel");
    check(title->text()=="Recovery incomplete" && session->isActive(),"unconfirmed recovery remains visible and active");
    const auto attention=indicator->grab().toImage();
    check(attention!=idle && attention!=preparing,"incomplete recovery looks distinct from idle and pending states");
    window.resize(window.minimumSize());
    QCoreApplication::processEvents();
    auto *hint=window.findChild<QLabel *>("statusHintLabel");
    auto *action=window.findChild<QPushButton *>("connectButton");
    check(hint->isVisible() && hint->height()>=hint->heightForWidth(hint->width())
        && title->height()>=title->heightForWidth(title->width()) && hint->geometry().bottom()<action->y()
        && action->text()=="Retry recovery","the smallest home fits the recovery explanation above the retry action");
    const auto accessible=QAccessible::queryAccessibleInterface(title);
    check(accessible && accessible->text(QAccessible::Name)==title->text(),
        "a screen reader receives the actual incomplete-recovery state");
    window.findChild<QPushButton *>("detailsButton")->click();
    auto *details=window.findChild<ConnectionDetailsDialog *>();
    const auto copied=copyConnectionLog(details);
    check(copied.contains("Recovery: Retry network recovery · network=retry_required.timed_out")
        && copied.contains("event=network.prepare status=failed changes_possible=false")
        && copied.contains("event=network.restore network=retry_required.timed_out")
        && copied.contains("status=timed_out changes_possible=true") && copied.contains("elapsed_ms="),
        "the copied log pairs current recovery state with the original failure and timed-out cleanup");
    details->reject();
    session->stop();
    bool errorShown=false;QTimer acknowledgeError;
    QObject::connect(&acknowledgeError,&QTimer::timeout,&window,[&]{
        for(auto *widget:QApplication::topLevelWidgets())if(auto *box=qobject_cast<PromptDialog *>(widget);box && box->isVisible()){
            errorShown=true;box->accept();
        }
    });acknowledgeError.start(1);
    emit network->stopped(network->attempt,{});acknowledgeError.stop();
    check(!session->isActive() && session->state()==ConnectionState::Failed && errorShown
        && title->text()=="Disconnected","confirmed recovery distinguishes released capture from its retained earlier error");
    check(accessible->text(QAccessible::Name)==title->text(),"the accessible state follows confirmed recovery");
}
static void accessPath(MainWindow &window,ApplicationLogger &logger,ApplicationLogFile &log) {
    struct Engine : CoreEngine {
        quint64 query=0;
        bool start(const ConnectionOptions &,Operation) override { emit sessionStarted("71");return true; }
        void stop() override { emit finished(ConnectionError::NONE); }
        void respond(const QJsonObject &) override {}
        void describeRoute(const QString &id,quint64 request,const QString &host,const QString &protocol,quint16 port) override {
            check(id=="71" && host=="portal.example.edu" && protocol=="tcp" && (port==443 || port==65535),
                "look up only the requested target in the active session");
            query=request;
        }
    };
    auto *core=new Engine;
    ConnectionSession session(core);
    NetworkPolicySession policy(core,[]{return DnsSnapshot{};},nullptr,[]{return false;});
    ConnectionDiagnostics diagnostics(core,&session,&policy,window.findChild<SystemProxySession *>());
    ConnectionDetailsDialog details(&diagnostics,&policy,&logger,&log,&window);
    details.openDetails();
    const auto textArea=[](QTreeWidget *tree) {
        QStyleOptionViewItem cell;
        cell.initFrom(tree);
        cell.rect=QRect(0,0,160,48);
        cell.features=QStyleOptionViewItem::HasDisplay;
        cell.text="Label";
        return tree->style()->subElementRect(QStyle::SE_ItemViewItemText,&cell,tree);
    };
    const auto overviewArea=textArea(details.findChild<QTreeWidget *>("diagnosticReport"));
    auto *tabs=details.findChild<QTabWidget *>("detailsTabs");
    tabs->setCurrentWidget(details.findChild<QWidget *>("routeTab"));
    auto *host=details.findChild<QLineEdit *>("routeHost");
    auto *protocol=details.findChild<QComboBox *>("routeProtocol");
    auto *port=details.findChild<QSpinBox *>("routePort");
    auto *button=details.findChild<QPushButton *>("routeButton");
    auto *results=details.findChild<QTreeWidget *>("routeReport");
    QCoreApplication::processEvents();
    check(!button->isEnabled() && !results->isVisible() && details.findChild<QLabel *>("routeMessage")->text().contains("Connect"),
        "offline rule check explains when it is available");
    ConnectionOptions options;
    options.routingMode=RoutingMode::LocalProxy;
    check(session.start(options,{}),"start the isolated rule viewer");
    emit core->connectionEstablished();
    host->setText("https://portal.example.edu/account?private=1");
    button->click();
    check(!core->query && details.findChild<QLabel *>("routeMessage")->text().contains("just the hostname"),
        "reject URLs before handing a possible path or query string to the engine");
    host->setText(" portal.example.edu ");
    const auto summary=diagnostics.report();
    check(!core->query && button->isEnabled() && !button->icon().isNull() && !button->text().isEmpty()
        && button->height()==host->height() && host->height()==protocol->height() && host->height()==port->height(),
        "the four adjacent controls align and entering a target never queries it");
    QKeyEvent enter(QEvent::KeyPress,Qt::Key_Return,Qt::NoModifier);
    QApplication::sendEvent(host,&enter);
    const auto previous=core->query;
    check(previous && !button->isEnabled(),"Enter checks once and blocks duplicate submissions");
    port->setValue(65535);
    const auto *digits=port->findChild<QLineEdit *>();
    check(digits->rect().marginsRemoved(digits->textMargins()).width()>=digits->fontMetrics().horizontalAdvance(port->text())+4,
        "the route editor shows all five port digits next to the step buttons");
    button->click();
    const QJsonObject match{{"grant","domain"},{"dns","gateway_rule"},{"record","cache"},{"protection","none"}};
    emit core->routeDescribed("71",previous,match,CoreEngine::RequestStatus::Success);
    emit core->routeDescribed("70",core->query,match,CoreEngine::RequestStatus::Success);
    check(!button->isEnabled() && results->topLevelItemCount()==0,"late results cannot cross edits or connections");
    emit core->routeDescribed("71",core->query,match,CoreEngine::RequestStatus::Success);
    check(overviewArea==textArea(results),"the initial overview and the later rule report use the same cell insets");
    const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
    // A scaled desktop can cap the window before the guidance fits on one line.
    details.setFixedSize(details.size());
    QTranslator translator;
    check(translator.load(":/i18n/justconnect_zh_CN.qm"),"route translations");
    for (bool chinese:{false,true}) {
        if (chinese) qApp->installTranslator(&translator);
        QCoreApplication::processEvents();
        check(results->isVisible() && results->topLevelItemCount()==6 && results->topLevelItem(0)->text(0)==
            (chinese?QString::fromUtf8("预计路径"):QString("Expected path")) &&
            results->topLevelItem(3)->text(1).contains(chinese?QString::fromUtf8("未改动"):QString("Unchanged")) &&
            results->topLevelItem(5)->text(1).contains("Firefox") && host->text().trimmed()=="portal.example.edu" &&
            port->value()==65535 && button->isEnabled() && !diagnostics.report().contains("portal.example.edu"),
            "switching language preserves the target and result without adding them to diagnostics");
        if (!report.isEmpty()) check(details.grab().save(QDir(report).filePath(chinese?"access-path-zh.png":"access-path.png")),
            "capture translated rule viewer");
        auto *help=results->topLevelItem(5);
        // A label in a fallback font can be taller than the other single-line rows.
        for (int extraPoints:{0,3}) {
            auto labelFont=results->font();
            labelFont.setPointSizeF(labelFont.pointSizeF()+extraPoints);
            help->setFont(0,labelFont);
            QCoreApplication::processEvents();
            const auto height=[&]{return results->visualItemRect(help).height();};
            const auto originalSize=results->size();
            const int originalWidth=results->columnWidth(1),originalHeight=height();
            const int textWidth=results->fontMetrics().horizontalAdvance(help->text(1));
            const auto wide=QSize(results->width()+textWidth+64-originalWidth,700);
            results->resize(wide);
            QCoreApplication::processEvents();
            const int singleLine=height();
            check(results->columnWidth(1)>textWidth && singleLine>0 && (textWidth<originalWidth || originalHeight>singleLine),
                "long application guidance wraps instead of losing the last line");
            // The whole string now fits the column, but not its padded text area.
            results->resize(results->width()+textWidth+12-results->columnWidth(1),results->height());
            UiWait::until(__FILE__,__LINE__,[&]{return height()>singleLine;},1000);
            results->resize(wide);
            UiWait::until(__FILE__,__LINE__,[&]{return height()==singleLine;},1000);
            help->setData(0,Qt::FontRole,{});
            results->resize(originalSize);
        }
        check(host->text()=="portal.example.edu" && host->cursorPosition()==0,
            "the submitted hostname is trimmed and visible from the start");
    }
    qApp->removeTranslator(&translator);
    QCoreApplication::processEvents();
    check(diagnostics.report()==summary,"viewing a destination does not change the shared report");
    protocol->setCurrentIndex(1);
    check(!results->isVisible() && results->topLevelItemCount()==0,"changing transport discards the result");
    details.reject();
    check(host->text().isEmpty() && !host->isUndoAvailable(),"closing details clears the target and edit history");
    details.openDetails();
    tabs->setCurrentWidget(details.findChild<QWidget *>("routeTab"));
    host->setText("portal.example.edu");
    protocol->setCurrentIndex(0);
    button->click();
    session.stop();
    emit core->routeDescribed("71",core->query,match,CoreEngine::RequestStatus::Success);
    check(!button->isEnabled() && results->topLevelItemCount()==0 && host->text().isEmpty(),
        "disconnect clears the target and invalidates an outstanding read");
}

static void localProxyDetails(MainWindow &window,bool enableHttp) {
    auto *session=window.findChild<ConnectionSession *>();
    auto *core=session->findChild<CoreEngine *>();
    auto *indicator=window.findChild<QWidget *>("statusIndicator");
    const auto idle=indicator->grab().toImage();
    QTcpServer gateway,socks,http;
    check(gateway.listen(QHostAddress::LocalHost) && socks.listen(QHostAddress::LocalHost)
        && http.listen(QHostAddress::LocalHost),"isolated proxy and gateway ports");
    ConnectionOptions profile;
    profile.endpoint.server="127.0.0.1";profile.endpoint.port=gateway.serverPort();
    profile.routingMode=RoutingMode::LocalProxy;
    profile.proxy.socksBind="127.0.0.1:"+QString::number(socks.serverPort());
    if (enableHttp) profile.proxy.httpBind="127.0.0.1:"+QString::number(http.serverPort());
    socks.close();http.close();
    QString generation;
    QObject::connect(core,&CoreEngine::sessionStarted,&gateway,[&](const QString &value){generation=value;});
    check(session->start(profile,{}),"start a local session on loopback");
    UiWait::until(__FILE__,__LINE__,[&]{return gateway.hasPendingConnections() && !generation.isEmpty();});
    const auto waiting=indicator->grab().toImage();
    // Present terminal sign-in outcomes while the loopback fixture holds the handshake.
    auto *hint=window.findChild<QLabel *>("statusHintLabel");
    if (!enableHttp) {
        const auto now=QDateTime::currentDateTimeUtc();
        emit core->observation("authentication","required",now);
        emit session->stateChanged(ConnectionState::Failed);
        check(hint->isVisible() && hint->text().contains("Select Connect"),
            "a session that needs sign-in again points to the primary action");
        emit core->observation("authentication","failed",now);
        emit session->stateChanged(ConnectionState::Failed);
        check(hint->isVisible() && hint->text().contains("sign-in method"),
            "a rejected sign-in leaves a specific next step after dismissing the alert");
        emit core->observation("authentication","succeeded",now);
    }
    emit core->connectionEstablished();
    const auto ready=indicator->grab().toImage();
    check(waiting!=idle && ready!=idle && ready!=waiting,"the home distinguishes idle, sign-in and proxy readiness");
    auto *tray=window.findChild<QSystemTrayIcon *>();
    check(window.findChild<QLabel *>("statusTitleLabel")->text()=="Local proxy ready"
        && tray->toolTip().contains("Local proxy ready") && !tray->toolTip().contains("Clash"),
        "the window and tray identify the proxy without assuming a client");
    window.findChild<QPushButton *>("detailsButton")->click();
    auto *details=window.findChild<QDialog *>("detailsDialog");
    auto *help=details->findChild<QLabel *>("proxySetupHelp");
    auto *destinations=details->findChild<QTreeWidget *>("diagnosticReport");
    const auto localEntry=[&] {
        const auto entries=destinations->findItems("Local entry",Qt::MatchExactly);
        check(entries.size()==1,"one overview row owns the local addresses");
        return entries.first()->text(1);
    };
    check(help->isVisible() && help->text().contains("socks5h://")
        && !details->findChild<QPushButton *>("diagnosticRulesButton")->isVisible()
        && !window.findChild<QAction *>("inspectNetworkAction")->isEnabled(),
        "local sessions explain proxy DNS without offering system controls");
    const auto controls=details->findChild<QWidget *>("overviewTab")->findChildren<QPushButton *>();
    check(!hint->isVisible()
        && localEntry()=="SOCKS5 "+profile.proxy.socksBind+(enableHttp ? " · HTTP "+profile.proxy.httpBind : QString())
        && std::none_of(controls.cbegin(),controls.cend(),[](auto *button){return button->isVisible();}),
        "proxy addresses appear in the overview without a home hint or extra actions");
    const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
    if (enableHttp) {
        QSettings saved(SavedConnectionStore().connectionPath(""),QSettings::IniFormat);
        const auto original=saved.value("Common/ConnectAfterStart");
        const auto version=QApplication::applicationVersion();
        QApplication::setApplicationVersion("0.1.0");
        auto *checker=window.findChild<UpdateChecker *>();
        for (bool reconnect:{false,true}) {
            saved.setValue("Common/ConnectAfterStart",reconnect);
            emit checker->checkFinished(UpdateChecker::CheckResult::InstallableUpdate,UpdateChecker::CheckMode::Automatic,"0.1.1");
            auto *prompt=qobject_cast<PromptDialog *>(QApplication::activeModalWidget());
            check(prompt && prompt->text().contains("disconnect campus access") && prompt->dismissButton()->text()=="Later"
                && prompt->dismissButton()->isDefault() && prompt->text().contains(reconnect ? "try to reconnect" : "reopen disconnected"),
                "a live session gets a safe default and an accurate restart warning");
            if (!report.isEmpty() && reconnect) check(prompt->grab().save(QDir(report).filePath("update-connected.png")),"capture update warning");
            QKeyEvent enter(QEvent::KeyPress,Qt::Key_Return,Qt::NoModifier);
            QApplication::sendEvent(prompt,&enter);
            check(!prompt->isVisible() && session->localProxyReady() && !checker->hasStagedUpdate(),
                "deferring the offer leaves campus access active and no installer staged");
        }
        saved.setValue("Common/ConnectAfterStart",original);
        QApplication::setApplicationVersion(version);
    }
    if (enableHttp && !report.isEmpty()) check(window.grab().save(QDir(report).filePath("proxy-ready.png"))
        && details->grab().save(QDir(report).filePath("proxy-details.png")),"save proxy UI evidence");
    const auto sessionLog=copyConnectionLog(details);
    check(sessionLog.contains("Routing mode: Local proxy only") && sessionLog.contains(localEntry())
        && sessionLog.contains("event=start mode=local_proxy") && sessionLog.contains("event=ready"),
        "one log includes both current listeners and earlier connection events");
    auto *script=window.findChild<QAction *>("copyClashScriptAction");
    auto *install=window.findChild<QAction *>("importClashScriptAction");
    check(script->isVisible() && script->isEnabled() && install->isVisible(),"a ready local proxy offers script export");
    if (enableHttp) {
        using Status=CoreEngine::RequestStatus;
        auto resources=QJsonObject{{"listeners",QJsonObject{{"socks",profile.proxy.socksBind}}},
            {"domain_resources",QJsonObject{}},{"ip_resources",QJsonArray{}}};
        const auto complete=[&](Status status) {
            emit core->snapshotReady(CoreEngine::Snapshot::Resources,generation,{{"resources",resources}},status);
        };
        const auto previous=QApplication::clipboard()->text();
        script->trigger();
        check(!script->isEnabled() && !install->isEnabled() && hint->isVisible() && hint->text().contains("Reading campus rules"),
            "resource reads share one busy state");
        complete(Status::Failed);
        check(script->isEnabled() && hint->text().contains("Could not read") && QApplication::clipboard()->text()==previous,
            "failed resource reads keep the clipboard and offer retry");
        script->trigger();complete(Status::Success);
        check(hint->text().contains("No eligible") && QApplication::clipboard()->text()==previous,
            "empty grants never replace a previous clipboard entry");
        resources["proxy_export_status"]=QJsonObject{{"course.example.edu","dns_unavailable"}};
        script->trigger();complete(Status::Success);
        check(hint->text().contains("See Details") && !destinations->findItems("No DNS answer",Qt::MatchExactly).isEmpty()
            && QApplication::clipboard()->text()==previous,"an empty export explains the missing DNS answer without touching the clipboard");
        resources["proxy_export_status"]=QJsonObject{{"course.example.edu","included"},{"192.0.2.19:22","unauthorized"},
            {"library.example.edu","covered"}};
        resources["domain_resources"]=QJsonObject{{"course.example.edu",QJsonArray{
            QJsonObject{{"protocol","tcp"},{"port_min",443},{"port_max",443}}}}};
        script->trigger();complete(Status::Success);
        check(hint->text().contains("script copied") && QApplication::clipboard()->text().contains("course.example.edu")
            && QApplication::clipboard()->text().contains(QString::number(socks.serverPort())),
            "retry uses the running endpoint even when stored defaults have a different mode");
        check(hint->text().contains("See Details") && destinations->findItems("No DNS answer",Qt::MatchExactly).isEmpty()
            && destinations->findItems("1 added · 1 already covered · 1 skipped",Qt::MatchExactly,1).size()==1
            && destinations->findItems("Included",Qt::MatchExactly).size()==1
            && destinations->findItems("Already covered",Qt::MatchExactly).size()==1
            && destinations->findItems("No gateway grant",Qt::MatchExactly).size()==1
            && !QApplication::clipboard()->text().contains("192.0.2.19"),
            "a retry replaces all earlier outcomes with the actual entries, coverage and omissions");
        const auto log=copyConnectionLog(details);
        check(!log.contains("course.example.edu") && !log.contains("library.example.edu") && !log.contains("192.0.2.19")
            && log.startsWith(sessionLog),"copying the log omits configured export targets and preserves earlier evidence");
        if (!report.isEmpty()) check(details->grab().save(QDir(report).filePath("clash-destinations.png")),"capture rule outcomes");
#if defined(Q_OS_LINUX) || defined(Q_OS_WIN)
        const auto scriptPath=ClashExtension::vergeGlobalScriptPath();
        check(!scriptPath.isEmpty() && install->text().contains("Import into"),"the test Verge profile is recognized");
        for (const bool accept:{false,true}) {
            QTimer::singleShot(0,&window,[&] {
                auto *prompt=qobject_cast<PromptDialog *>(QApplication::activeModalWidget());
                check(prompt && prompt->text().contains("1 total") && prompt->text().contains("1 skipped")
                    && prompt->text().contains("take priority") && prompt->dismissButton()->isDefault(),
                    "review the global rule order and skipped count before confirming");
                if (accept && !report.isEmpty()) check(prompt->grab().save(QDir(report).filePath("clash-preview.png")),"capture import preview");
                (accept ? prompt->primaryButton() : prompt->dismissButton())->click();
            });
            install->trigger();complete(Status::Success);
            UiWait::until(__FILE__,__LINE__,[&]{return install->isEnabled();});
            if (!accept) check(!hint->isVisible() && QFileInfo(scriptPath).size()==0 && !QFileInfo::exists(scriptPath+".justconnect.bak"),
                "cancelling import clears progress and leaves the user file untouched without a backup");
        }
        QFile result(scriptPath);
        check(result.open(QIODevice::ReadOnly) && result.readAll().contains("course.example.edu")
            && hint->isVisible() && hint->text().contains("Reactivate profiles"),"import writes the script and shows the required activation step");
        if (!report.isEmpty()) check(window.grab().save(QDir(report).filePath("clash-imported.png")),"capture Clash feedback");
#endif
    }
    session->stop();
    UiWait::until(__FILE__,__LINE__,[&]{return !session->isActive();});
    check(destinations->findItems("Clash export",Qt::MatchExactly).isEmpty(),"disconnect removes configured targets");
    check(indicator->grab().toImage()==idle,"disconnect restores the idle artwork with no ready badge");
    check(localEntry()=="Not active" && !help->isVisible() && !tray->toolTip().contains("Local proxy ready"),
        "disconnect removes both stale URLs and the ready state");
    check(!details->findChild<QPushButton *>("diagnosticRulesButton")->isVisible()
        && !details->findChild<QPushButton *>("refreshDiagnosticsButton")->isVisible()
        && !window.findChild<QAction *>("inspectNetworkAction")->isEnabled(),
        "a stopped local proxy does not offer automatic routing controls");
    check(!script->isVisible() && !install->isVisible() && !hint->text().contains("Clash"),"disconnect clears the script actions and success hint");
#if defined(Q_OS_LINUX) || defined(Q_OS_WIN)
    if (enableHttp) {
        auto *remove=window.findChild<QAction *>("removeClashScriptAction");
        const auto path=ClashExtension::vergeGlobalScriptPath();
        check(remove->isVisible() && remove->isEnabled(),"removal remains available after disconnect");
        bool removed=false;
        QTimer acknowledge;
        QObject::connect(&acknowledge,&QTimer::timeout,[&] {
            auto *dialog=qobject_cast<PromptDialog *>(QApplication::activeModalWidget());
            if (!dialog) return;
            if (dialog->dismissButton()) {
                check(dialog->text().contains("all Clash Verge Rev profiles") && dialog->dismissButton()->isDefault(),
                    "removal is explicit about the global scope");
            } else {
                check(dialog->text().contains("Reactivate profiles"),"removal explains how to activate the restored script");
                removed=true;
            }
            dialog->primaryButton()->click();
        });
        acknowledge.start(5);
        remove->trigger();
        UiWait::until(__FILE__,__LINE__,[&]{return removed;});
        check(!remove->isVisible() && QFileInfo(path).size()==0 && QFileInfo::exists(path+".justconnect.bak"),
            "removal restores the exact empty file, retains the backup and hides the action");
    }
#endif
    details->reject();
}
static void profileMenusKeepTheirActions(MainWindow &window,const QString &profile) {
    auto *menuButton=window.findChild<QToolButton *>("profileMenuButton");
    auto *menu=menuButton->menu();
    auto *menuBarProfiles=window.findChild<QMenu *>("profileMenu");
    auto *tray=window.findChild<QSystemTrayIcon *>();
    QMenu *trayMenu=nullptr;
    for (auto *action:tray->contextMenu()->actions()) if (action->menu()) trayMenu=action->menu();
    check(menu && trayMenu && menuBarProfiles && menu!=menuBarProfiles,
        "home, tray and native menu bar use separate profile menus");
    auto *editAction=window.findChild<QAction *>("settingAction");
    auto *addAction=window.findChild<QAction *>("addConnectionAction");
    auto *copyScript=window.findChild<QAction *>("copyClashScriptAction");
    auto *importScript=window.findChild<QAction *>("importClashScriptAction");
    check(menu->actions().contains(editAction) && menu->actions().contains(addAction)
        && menuBarProfiles->actions().contains(editAction) && menuBarProfiles->actions().contains(addAction),
        "the home and native profile menus expose the same edit and add actions");
    check(copyScript && importScript && !copyScript->isEnabled() && !importScript->isEnabled(),
        "Clash actions require a live local proxy");
    auto *deleteAction=window.findChild<QAction *>("deleteConnectionAction");
    auto *clearCache=window.findChild<QAction *>("clearAuthenticationCacheAction");
    for (auto *surface : {menu,menuBarProfiles}) {
        const auto actions = surface->actions();
        const auto copyIndex = actions.indexOf(copyScript);
        check(copyIndex>=2 && copyIndex+4<actions.size() && actions[copyIndex-2]==deleteAction
            && actions[copyIndex-1]->isSeparator() && actions[copyIndex+1]==importScript
            && actions[copyIndex+2]==window.findChild<QAction *>("removeClashScriptAction")
            && actions[copyIndex+3]->isSeparator() && actions[copyIndex+4]==clearCache,
            "Clash actions share a group between connection management and cleanup");
    }
    editAction->trigger();
    auto *editor=window.findChild<SettingWindow *>();
    check(editor && editor->isVisible(),"edit control opens the active profile");
    auto *scroll=editor->findChild<QScrollArea *>("loginTab");
    auto *dns=editor->findChild<QPlainTextEdit *>("domainDnsRulesEdit");
    check(scroll && dns && scroll->isAncestorOf(dns) && !editor->findChild<QComboBox *>("languageComboBox"),"profile editing contains connection fields and no application preferences");
    check(dns->isVisibleTo(editor),"domain DNS is directly available on the connection page");
    editor->reject();
    QApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    const auto checked=[](QMenu *menu) {
        QString result;
        for (auto *action:menu->actions()) if (action->isCheckable() && action->isChecked()) {
            check(result.isEmpty(),"profile selection remains exclusive");result=action->text();
        }
        return result;
    };
    const auto initial=checked(menu);
    check(!initial.isEmpty() && checked(trayMenu)==initial && checked(menuBarProfiles)==initial,
        "profile menus start with the same selection");
    SavedConnectionStore storage;
    QSettings defaultProfile(storage.connectionPath(""),QSettings::IniFormat);
    defaultProfile.setValue("JustConnect/ConnectionKind","Custom");
    defaultProfile.remove(DefaultSettings::SignInMethodName);
    defaultProfile.setValue("JustConnect/ServerAddress","vpn.fudan.edu.cn");defaultProfile.sync();
    QSettings namedProfile(storage.connectionPath(profile),QSettings::IniFormat);
    namedProfile.setValue("JustConnect/ConnectionKind","Custom");
    namedProfile.setValue(DefaultSettings::RoutingModeKey,DefaultSettings::LocalProxyMode);
    namedProfile.setValue(DefaultSettings::SocksPortKey,32081);
    namedProfile.setValue("JustConnect/ServerAddress","vpn.other-campus.invalid");namedProfile.sync();
    const auto groups=window.findChildren<QActionGroup *>().size();
    const auto homeActions = menu->actions();
    const auto trayActions = trayMenu->actions();
    const auto menuBarActions = menuBarProfiles->actions();
    for (auto *action:trayActions)
        check(action->isCheckable() && homeActions.contains(action) && menuBarActions.contains(action),
            "all three menus share profile selection and the tray contains no editing commands");
    auto *diagnostics=window.findChild<ConnectionDiagnostics *>();
    auto *session=window.findChild<ConnectionSession *>();
    for (int i=0;i<10;++i) for (const auto &name:QStringList{profile,initial}) {
        auto *source=i%2?trayMenu:menu;
        QAction *choice=nullptr;
        for (auto *action:source->actions()) if (action->isCheckable() && action->text()==name) choice=action;
        check(choice,"target profile is present after rebuilding the menu");
        choice->trigger();
        const auto report=diagnostics->report();
        check(report.contains("Local proxy only")==(name==profile) && !report.contains("setup_restore_failed")
            && !report.contains("32081"),"a newly selected profile shows its own mode and no previous error or inactive port");
        if (name==profile && i==0) {
            window.findChild<QPushButton *>("detailsButton")->click();
            auto *details=window.findChild<QDialog *>("detailsDialog");
            const auto log=copyConnectionLog(details);
            check(log.startsWith(report) && log.startsWith("JustConnect") && !log.contains(profile)
                && !log.contains("vpn.other-campus.invalid") && !log.contains("setup_restore_failed")
                && !log.contains(namedProfile.fileName()),"a profile switch clears previous log entries and omits personal paths, names and addresses");
            details->reject();
        }
        if (name==profile) emit session->diagnostic("setup_restore_failed");
        check(checked(menu)==name && checked(trayMenu)==name && checked(menuBarProfiles)==name,
            "home, tray and native profile selections stay synchronized");
        check(!copyScript->isEnabled(),"script export stays disabled on every disconnected connection");
        check(menuButton->text()==name && menuButton->toolTip().contains(
            name==profile ? "vpn.other-campus.invalid" : "vpn.fudan.edu.cn"),
            "home shows the selected connection name and its tooltip shows the server address");
        const auto accessible=QAccessible::queryAccessibleInterface(menuButton);
        check(accessible && accessible->text(QAccessible::Name).contains(name),
            "the current preset or server is also available to a screen reader");
        check(window.findChildren<QActionGroup *>().size()==groups
            && menu->actions()==homeActions && trayMenu->actions()==trayActions && menuBarProfiles->actions()==menuBarActions,
            "switching between existing profiles preserves all menu actions and groups");
    }
    defaultProfile.sync();
    check(defaultProfile.value("JustConnect/ConnectionKind")=="Custom" && menuButton->text()==initial,
        "the default connection displays Fudan for its known server without converting the saved connection kind");
    editAction->trigger();
    auto *defaultEditor=window.findChild<SettingWindow *>();
    check(defaultEditor && defaultEditor->isVisible(),"open the existing unnamed connection in the editor");
    auto *defaultMethod=defaultEditor->findChild<QComboBox *>("authTypeComboBox");
    check(defaultMethod->currentText()=="Fudan UIS" && defaultMethod->count()==1
        && !defaultEditor->findChild<QLineEdit *>("serverAddressLineEdit")->isReadOnly(),
        "an existing Fudan endpoint and sign-in realm use the preset caption with a compact picker");
    defaultEditor->reject();QApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
    if (!report.isEmpty()) check(window.grab().save(QDir(report).filePath("home-configured.png")),"save the configured preset identity on the actual home");
    const auto openDraft=[&](bool reuse=false,const QString &draftName="direct-add") {
        QTimer::singleShot(0,&window,[&] {
            auto *dialog=qobject_cast<QDialog *>(QApplication::activeModalWidget());
            check(dialog && dialog->objectName()=="connectionNameDialog","add control asks for the profile name");
            auto *name=dialog->findChild<QLineEdit *>("connectionNameEdit");
            auto *label=dialog->findChild<QLabel *>("connectionNameLabel");
            auto *hint=dialog->findChild<QLabel *>("connectionNameHint");
            auto *next=dialog->findChild<QPushButton *>("connectionNamePrimary");
            auto *cancel=dialog->findChild<QPushButton *>("connectionNameCancel");
            auto *sameServer=dialog->findChild<QCheckBox *>("reuseServerCheckBox");
            check(sameServer && !sameServer->isChecked(),"a new connection starts independent by default");
            if (reuse) {
                const auto original=dialog->size();
                const int checkboxY=sameServer->y();
                const auto toggle=[&] {
                    sameServer->click();
                    QCoreApplication::sendPostedEvents(nullptr,QEvent::LayoutRequest);
                    check(dialog->width()==original.width() && qAbs(sameServer->y()-checkboxY)<=1,
                        "the reuse checkbox stays in place when its guidance opens or closes");
                };
                toggle();
                check(dialog->height()>original.height()
                    && hint->y()-name->geometry().bottom()-1>=dialog->layout()->spacing()
                    && hint->height()>=hint->heightForWidth(hint->width()),
                    "server reuse guidance expands below the checkbox without squeezing its field hint");
                toggle();
                check(qAbs(dialog->height()-original.height())<=1,"collapsing reuse guidance restores the initial height");
                toggle();
            }
            check(cancel && next && cancel->geometry().right()<next->geometry().left() && next->isDefault(),
                "add places Cancel to the left of the default action");
            check(next->text()=="Continue" && label->buddy()==name && hint->geometry().top()>name->geometry().bottom()
                && hint->font().pointSizeF()<label->font().pointSizeF() && name->accessibleDescription()==hint->text(),
                "add explains its next step and shows naming rules as a secondary field hint");
            if (!report.isEmpty()) check(dialog->grab().save(QDir(report).filePath(reuse ? "add-same-server.png" : "add-connection-prompt.png")),
                "save the native connection name dialog");
            check(next->isEnabled() && name->placeholderText().isEmpty() && name->toolTip()=="Automatic name",
                "the empty field describes automatic naming on hover without showing a draft");
            name->setText(QString::fromUtf8("中文 / __"));
            check(!next->isEnabled() && name->toolTip().isEmpty() && hint->text().contains("Enter"),"unusable names cannot silently become an automatic profile");
            name->setText(profile);
            check(next->isEnabled() && hint->text().contains("number"),"adding a duplicate explains automatic numbering");
            name->setText("  Work / _ lab ");
            check(next->isEnabled() && hint->text().contains("Work_lab") && name->accessibleDescription()==hint->text(),
                "formatted names are previewed in place and announced to assistive technology");
            if (!report.isEmpty() && !reuse) check(dialog->grab().save(QDir(report).filePath("add-name-preview.png")),
                "save the normalized profile name preview");
            name->setText(draftName);
            next->click();
        });
        addAction->trigger();
        auto *draft=window.findChild<SettingWindow *>();
        check(draft && draft->isVisible() && !draft->findChild<QComboBox *>("languageComboBox"),
            "Continue opens the connection editor directly");
        return draft;
    };
    const auto newPath=storage.connectionPath("direct-add");
    auto *created=openDraft();
    check(!QFileInfo::exists(newPath) && checked(menu)==initial && checked(trayMenu)==initial,
        "opening a draft leaves the current connection selected and adds no file");
    auto *newMethod=created->findChild<QComboBox *>("authTypeComboBox");
    check(created->findChild<QLineEdit *>("serverAddressLineEdit")->text().isEmpty()
        && created->findChild<QLineEdit *>("usernameLineEdit")->text().isEmpty()
        && newMethod->currentIndex()==-1 && !newMethod->placeholderText().isEmpty()
        && newMethod->findText(newMethod->placeholderText())==-1 && newMethod->findData("psw")>=0
        && created->findChild<QPlainTextEdit *>("domainDnsRulesEdit")->toPlainText().isEmpty(),
        "a new connection starts blank even when added from Fudan");
    created->findChild<QPushButton *>("dismissSettingsButton")->click();
    QApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    check(!QFileInfo::exists(newPath) && checked(menu)==initial && checked(trayMenu)==initial,
        "cancelling the editor discards the new connection");
    defaultProfile.setValue("Credential/Username","original-user");
    defaultProfile.setValue("JustConnect/PhoneNumber","12345678");
    defaultProfile.setValue("JustConnect/TLSVerify",false);
    defaultProfile.sync();
    created=openDraft(true);
    check(created->findChild<QLineEdit *>("serverAddressLineEdit")->text()=="vpn.fudan.edu.cn"
        && created->findChild<QComboBox *>("authTypeComboBox")->currentText()=="Fudan UIS"
        && created->findChild<QLabel *>("linkedAccountLabel")->text().contains("first saved")
        && created->findChild<QLineEdit *>("phoneNumberLineEdit")->text().isEmpty()
        && created->findChild<QCheckBox *>("tlsVerifyCheckBox")->isChecked()
        && !created->findChild<QCheckBox *>("allowUnverifiedNodesCheckBox")->isChecked()
        && created->findChild<QPlainTextEdit *>("domainDnsRulesEdit")->toPlainText().isEmpty(),
        "only the selected gateway and method carry over, without identity, trust exceptions or routing rules");
    created->reject();
    QApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    check(!QFileInfo::exists(newPath) && defaultProfile.value("Credential/Username")=="original-user",
        "discarding an account draft leaves the original account unchanged");
    defaultProfile.setValue("JustConnect/TLSVerify",true);
    defaultProfile.setValue("JustConnect/PhoneNumber","");
    defaultProfile.setValue("Credential/Username","");
    defaultProfile.sync();
    created=openDraft();
    created->findChild<QLineEdit *>("serverAddressLineEdit")->setText("vpn.new-campus.invalid");
    auto *method=created->findChild<QComboBox *>("authTypeComboBox");
    method->setCurrentIndex(method->findData("psw"));
    created->findChild<QLineEdit *>("usernameLineEdit")->setText("new-account");
    created->findChild<QPushButton *>("saveProfileButton")->click();
    QApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    QSettings saved(newPath,QSettings::IniFormat);
    check(!window.findChild<SettingWindow *>() && QFileInfo::exists(newPath)
        && checked(menu)=="direct-add" && checked(trayMenu)=="direct-add" && checked(menuBarProfiles)=="direct-add"
        && saved.value("JustConnect/ServerAddress")=="vpn.new-campus.invalid"
        && saved.value("Credential/Username")=="new-account",
        "Save publishes the configured connection once and selects it everywhere");
    QTimer::singleShot(0,&window,[&] {
        auto *dialog=qobject_cast<QDialog *>(QApplication::activeModalWidget());
        check(dialog && dialog->objectName()=="connectionNameDialog","rename opens the shared name dialog");
        auto *name=dialog->findChild<QLineEdit *>("connectionNameEdit");
        auto *label=dialog->findChild<QLabel *>("connectionNameLabel");
        auto *hint=dialog->findChild<QLabel *>("connectionNameHint");
        auto *primary=dialog->findChild<QPushButton *>("connectionNamePrimary");
        auto *cancel=dialog->findChild<QPushButton *>("connectionNameCancel");
        check(cancel && primary && cancel->geometry().right()<primary->geometry().left() && primary->isDefault(),
            "rename places Cancel to the left of the default action");
        check(name->text()=="direct-add" && primary->text()=="Rename"
            && hint->geometry().top()>name->geometry().bottom() && hint->font().pointSizeF()<label->font().pointSizeF(),
            "rename describes the action and places its secondary hint below the current name");
        if (!report.isEmpty()) check(dialog->grab().save(QDir(report).filePath("rename-connection-prompt.png")),
            "save the native rename dialog");
        check(!primary->isEnabled(),"the current name is not a rename");
        name->setText("   ");
        check(!primary->isEnabled(),"rename cannot publish an empty ID");
        name->setText(profile);
        check(!primary->isEnabled() && hint->text().contains("already"),"rename keeps a duplicate in the dialog for correction");
        name->setText("  Work "+QString(160,'a')+" lab ");
        check(primary->isEnabled() && !hint->toolTip().isEmpty() && hint->toolTip()==name->accessibleDescription(),
            "a long preview has a full tooltip and accessible description");
        cancel->click();
    });
    window.findChild<QAction *>("renameConnectionAction")->trigger();
    auto *credentials=window.findChild<CredentialAccess *>();
    UiWait::until(__FILE__,__LINE__,[&]{return !credentials->isBusy(newPath);});
    bool confirmedLayout=false;
    QTimer::singleShot(0,&window,[&] {
        auto *prompt=qobject_cast<PromptDialog *>(QApplication::activeModalWidget());
        check(prompt,"delete uses the shared confirmation");
        auto *remove=prompt->primaryButton();
        auto *cancel=prompt->dismissButton();
        check(remove->text()=="Delete" && remove->icon().isNull() && remove->property("promptPrimary").toBool()
            && cancel->isDefault() && prompt->findChild<QLabel *>("promptBody")->text().startsWith("Delete “direct-add”?"),
            "delete uses short copy, a blue text-only action and a safe keyboard default");
        if (!report.isEmpty()) check(prompt->grab().save(QDir(report).filePath("delete-connection-prompt.png")),
            "save the native delete confirmation");
        confirmedLayout=true;
        QKeyEvent enter(QEvent::KeyPress,Qt::Key_Return,Qt::NoModifier);
        QApplication::sendEvent(prompt,&enter);
    });
    window.findChild<QAction *>("deleteConnectionAction")->trigger();
    check(confirmedLayout && QFileInfo::exists(newPath) && checked(menu)=="direct-add",
        "Return cancels deletion and keeps the selected connection");
    auto *second=openDraft(true,"second-account");
    second->findChild<QLineEdit *>("usernameLineEdit")->setText("other-user");
    second->findChild<QPushButton *>("saveProfileButton")->click();
    QApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    QSettings other(storage.connectionPath("second-account"),QSettings::IniFormat);
    const auto scope=other.value(ConnectionCredentialVault::ScopeSetting).toString();
    check(checked(menu)=="second-account" && !scope.isEmpty() && scope!=saved.value(ConnectionCredentialVault::ScopeSetting)
        && saved.value("Credential/Username")=="new-account" && other.value("Credential/Username")=="other-user"
        && other.value("JustConnect/ServerAddress")==saved.value("JustConnect/ServerAddress"),
        "saving the second account preserves the first under a separate credential scope");
    UiWait::until(__FILE__,__LINE__,[&]{return !credentials->isBusy(other.fileName());});
    QTimer::singleShot(0,&window,[&] {
        auto *dialog=QApplication::activeModalWidget();
        check(dialog && dialog->objectName()=="connectionNameDialog","the second profile can be renamed");
        dialog->findChild<QLineEdit *>("connectionNameEdit")->setText("  Work / _ lab ");
        dialog->findChild<QPushButton *>("connectionNamePrimary")->click();
    });
    window.findChild<QAction *>("renameConnectionAction")->trigger();
    UiWait::until(__FILE__,__LINE__,[&]{return checked(menu)=="Work_lab";});
    QSettings renamed(storage.connectionPath("Work_lab"),QSettings::IniFormat);
    check(!QFileInfo::exists(other.fileName()) && checked(trayMenu)=="Work_lab" && menuButton->text()=="Work_lab"
        && renamed.value(ConnectionCredentialVault::ScopeSetting).toString()==scope && renamed.value("Credential/Username")=="other-user",
        "the previewed name reaches disk and both menus without changing the account scope");
}

class ScrollPaints final : public QObject {
public:
    explicit ScrollPaints(QString name) : name(std::move(name)) { qApp->installEventFilter(this); }
    QList<int> offsets;
    QList<int> contentPositions;
    bool barPainted = false;
    bool horizontalBarPainted = false;
    bool saveWasInactive = false;
protected:
    bool eventFilter(QObject *target, QEvent *event) override {
        if (event->type() != QEvent::Paint) return false;
        auto *widget = qobject_cast<QWidget *>(target);
        auto *area = widget ? widget->window()->findChild<QScrollArea *>(name) : nullptr;
        if (area && area->isVisible() && (widget==area->window() || widget==area->viewport() || widget==area->widget())) {
            auto *bar = area->verticalScrollBar();
            offsets.append(bar->value());
            contentPositions.append(area->widget()->y());
            barPainted |= bar->isVisible();
            horizontalBarPainted |= area->horizontalScrollBar()->isVisible();
            if (auto *save=area->window()->findChild<QPushButton *>("saveProfileButton"))
                saveWasInactive |= !save->isEnabled() || !save->isDefault();
        }
        return false;
    }
private:
    QString name;
};

static void changeLanguageFromSettings(MainWindow &window,const QString &language) {
    window.findChild<QAction *>("preferencesAction")->trigger();
    auto *dialog=window.findChild<QDialog *>("applicationSettingsDialog");
    auto *choice=dialog->findChild<QComboBox *>("languageComboBox");
    auto *behavior=dialog->findChild<QComboBox *>("closeBehaviorComboBox");
    check(choice && choice->findData(language)>=0,"settings expose the requested language");
    QCoreApplication::processEvents();QCoreApplication::sendPostedEvents(nullptr,QEvent::LayoutRequest);QCoreApplication::processEvents();
    const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
    if (!report.isEmpty()) {
        auto *viewport=dialog->findChild<QScrollArea *>()->viewport();
        check(choice->x()==behavior->x() && choice->width()==choice->sizeHint().width()
            && behavior->width()==behavior->sizeHint().width(),
            "preference dropdowns align on the left and fit their own contents");
        QLabel *languageLabel=nullptr;
        for (auto *label:dialog->findChildren<QLabel *>()) if (label->buddy()==choice) languageLabel=label;
        check(languageLabel && languageLabel->mapTo(viewport,QPoint()).x()<=4,
            "the compact fields keep their labels aligned with the left edge of the settings page");
        auto *controller=dialog->findChild<QPushButton *>("controllerSettingsButton");
        check(controller->mapTo(viewport,QPoint()).x()==languageLabel->mapTo(viewport,QPoint()).x(),
            "the instance chooser aligns with the section's left edge");
        check(viewport->rect().contains(QRect(controller->mapTo(viewport,QPoint()),controller->size())),
            "the default native settings size exposes the complete Clash chooser");
        check(dialog->grab().save(QDir(report).filePath("settings-"+ApplicationLanguage::instance().current()+".png")),"save native preferences screenshot");
        choice->showPopup();UiWait::until(__FILE__,__LINE__,[&]{return choice->view()->isVisible();});
        check(choice->view()->window()->grab().save(QDir(report).filePath("dropdown-"+ApplicationLanguage::instance().current()+".png")),
            "save the actual dropdown panel and selected item");choice->hidePopup();
    }
    check(!dialog->findChild<QLineEdit *>("serverAddressLineEdit") && !qobject_cast<SettingWindow *>(dialog),"the settings shortcut opens application preferences without connection fields");
    choice->setCurrentIndex(choice->findData(language));
    QCoreApplication::processEvents();
    dialog->resize(346,360);
    QCoreApplication::processEvents();
    check(choice->x()==behavior->x() && behavior->width()==behavior->sizeHint().width()
        && behavior->parentWidget()->contentsRect().contains(behavior->geometry()),
        "language changes release the old minimum field width before wrapping either row");
    const auto close=dialog->findChild<QDialogButtonBox *>("applicationSettingsButtons")->button(QDialogButtonBox::Close)->text().remove('&');
    check(dialog->windowTitle()==(language=="zh_CN"?QString::fromUtf8("应用设置"):QString("App settings"))
        && close.contains(language=="zh_CN"?QString::fromUtf8("关闭"):QString("Close"))
        && !close.contains(language=="zh_CN"?QString("Close"):QString::fromUtf8("关闭")),
        "the application title and Qt standard close action use the selected language together");
    dialog->findChild<QDialogButtonBox *>("applicationSettingsButtons")->button(QDialogButtonBox::Close)->click();
    QCoreApplication::processEvents();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    check(!window.findChild<QDialog *>("applicationSettingsDialog"),"closing application settings releases its independent dialog");
}
static void aboutDialog(MainWindow &window);

static void languagePreferences(MainWindow &window) {
    auto *action=window.findChild<QPushButton *>("connectButton");
    auto *session=window.findChild<ConnectionSession *>();
    emit session->diagnostic("tcp_tunnel_domain_denied_default_node");
    emit session->diagnostic("socks_destination_denied");
    emit session->diagnostic("persistence_failed");
    check(SavedConnectionStore().language()=="en" && ApplicationLanguage::instance().current()=="en" && action->text()=="Connect","a fresh application defaults to English");
    changeLanguageFromSettings(window,"zh_CN");
    aboutDialog(window);
    check(ApplicationLanguage::instance().current()=="zh_CN" && SavedConnectionStore().language()=="zh_CN" && action->text()==QString::fromUtf8("连接")
        && window.findChild<QSystemTrayIcon *>()->toolTip().contains(QString::fromUtf8("尚未连接")),"saving Chinese updates the existing main window and tray without recreating them");
    window.findChild<QPushButton *>("detailsButton")->click();
    auto *details=window.findChild<QDialog *>("detailsDialog");
    auto *copy=window.findChild<QPushButton *>("copyLogPushButton");
    auto *refresh=window.findChild<QPushButton *>("refreshDiagnosticsButton");
    auto *rules=window.findChild<QPushButton *>("diagnosticRulesButton");
    check(rules->x()>refresh->geometry().right()
        && details->findChild<QWidget *>("overviewTab")->findChildren<QPushButton *>().size()==2,
        "only refresh and network protection remain on the automatic overview");
    for (auto *button : {refresh,rules})
        check(!button->text().isEmpty() && !button->isFlat() && !button->icon().isNull()
            && button->height()==refresh->height() && button->iconSize()==refresh->iconSize()
            && button->width()>=button->sizeHint().width(),"overview actions share labeled, unclipped buttons");
    auto *overview=details->findChild<QTreeWidget *>("diagnosticReport");
    details->resize(details->width(),460);
    QCoreApplication::processEvents();
    const auto visible=[overview](const QString &label) {
        const auto matches=overview->findItems(label,Qt::MatchExactly);
        if (matches.size()!=1) return false;
        const auto rect=overview->visualItemRect(matches.first());
        return rect.isValid() && rect.top()>=0 && rect.bottom()<overview->viewport()->height();
    };
    check(visible(QStringLiteral("首次失败")) && visible(QStringLiteral("最近失败")),
        "both failure reasons fit above the fold on a short screen");
    const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
    if (!report.isEmpty()) check(details->grab().save(QDir(report).filePath("diagnostics-zh.png")),"save the translated overview");
    for (const qreal ratio:{1.0,1.25,1.5,1.75,2.0}) {
        const auto glyph=rules->icon().pixmap(rules->iconSize(),ratio).toImage();
        check(!glyph.isNull(),"the spaced button icon renders at every supported test scale");
        bool hasInk=false;
        for (int x=0;x<glyph.width();++x) for (int y=0;y<glyph.height();++y)
            hasInk|=glyph.pixelColor(x,y).alpha()>0;
        check(hasInk,"the gap check also observes a visible icon");
        for (int x=glyph.width()-qRound(4*glyph.devicePixelRatio());x<glyph.width();++x)
            for (int y=0;y<glyph.height();++y)
                check(glyph.pixelColor(x,y).alpha()==0,"text buttons reserve a consistent gap after the vector icon");
    }
    check(copy->text()==QStringLiteral("复制") && !copy->icon().pixmap(18,18).isNull()
        && QAccessible::queryAccessibleInterface(copy)->text(QAccessible::Name)==QStringLiteral("复制日志"),
        "the short translated copy label retains its full spoken action and glyph");
    const auto translatedLog=copyConnectionLog(details);
    check(translatedLog.contains(QString::fromUtf8("首次失败: 默认隧道节点拒绝了域名请求"))
        && translatedLog.contains("socks_destination_denied")
        && translatedLog.contains(QString::fromUtf8("未能保存登录信息")),
        "the same codes acquire translated reasons when changing language");
    check(details->isVisible() && details->windowTitle()==QString::fromUtf8("连接详情")
        && window.findChild<QAction *>("checkUpdateAction")->toolTip().contains(QString::fromUtf8("已禁用"))
        && overview->findItems(QStringLiteral("解析来源"),Qt::MatchExactly).size()==1,
        "subsequent details and update status use the selected language without a network check");
    changeLanguageFromSettings(window,"en");
    const auto englishLog=copyConnectionLog(details);
    check(copy->text()=="Copy" && QAccessible::queryAccessibleInterface(copy)->text(QAccessible::Name)=="Copy log",
        "the visible and spoken copy labels switch back with the open log");
    check(englishLog.contains("First failure: Default tunnel node")
        && englishLog.contains("Latest notice: Could not save sign-in data"),
        "changing back retains the first failure and the notice");
    check(details->isVisible() && details->windowTitle()=="Connection details" && action->text()=="Connect"
        && window.findChild<QAction *>("checkUpdateAction")->toolTip().contains("Disabled")
        && overview->findItems("DNS sources",Qt::MatchExactly).size()==1,"switching back updates an already open details window");
    overview->scrollToBottom();
    check(!visible("First failure"),"the lower network rows can be inspected separately");
    details->reject();
    window.findChild<QPushButton *>("detailsButton")->click();
    QCoreApplication::processEvents();
    check(visible("First failure") && visible("Latest failure"),"reopening details restores the failure summary");
    details->reject();
}

#define waitForUi(...) UiWait::until(__FILE__,__LINE__,__VA_ARGS__)
static void screenshot(QWidget *widget,const QString &name) {
    const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
    if (!report.isEmpty()) check(widget->grab().save(QDir(report).filePath(name)),"save synthetic native UI screenshot");
}
static void switchLanguage(const QString &next) {
    check(ApplicationLanguage::instance().savePreferences(next,SavedConnectionStore().closeToTray()),"save language with a draft open");
    QCoreApplication::processEvents();
    QCoreApplication::sendPostedEvents(nullptr,QEvent::LayoutRequest);
    QCoreApplication::processEvents();
}
static void authenticationLanguageChangesPreserveData(MainWindow &window) {
    auto *dialogs=window.findChild<AuthDialogCoordinator *>();dialogs->requestLogin("alice","typed-password");
    auto *login=window.findChild<LoginWindow *>();auto *remember=login->findChild<QCheckBox *>("saveLoginDetailCheckBox");remember->setChecked(true);
    switchLanguage("zh_CN");
    check(login->windowTitle()==QString::fromUtf8("登录") && login->findChild<QLineEdit *>("usernameLineEdit")->text()=="alice"
        && login->findChild<QLineEdit *>("passwordLineEdit")->text()=="typed-password" && remember->isChecked(),"language switching preserves login input and consent");
    auto *signIn=login->findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Ok);
    check(signIn->text()==QString::fromUtf8("登录"),"the translated sign-in action keeps its purpose after Qt relabels standard buttons");
    screenshot(login,"sign-in.png");
    auto *passwordField=login->findChild<QLineEdit *>("passwordLineEdit");
    auto *visibility=passwordField->findChild<QAction *>("visibilityAction");
    const auto concealed=visibility->icon().pixmap(18,18).toImage();visibility->trigger();
    const auto revealed=visibility->icon().pixmap(18,18).toImage();
    check(passwordField->echoMode()==QLineEdit::Normal && passwordField->text()=="typed-password"
        && !concealed.isNull() && !revealed.isNull() && revealed!=concealed,
        "the trailing eye toggles the rendered glyph and visibility without changing the password");
    visibility->trigger();check(passwordField->echoMode()==QLineEdit::Password,"the trailing eye conceals the password again");
    passwordField->setFocus();
    waitForUi([&]{return QApplication::activeWindow()==login && QApplication::focusWidget()==passwordField;});
    const auto toggleFromKeyboard=[&] {
        QKeyEvent key(QEvent::KeyPress,Qt::Key_H,Qt::ControlModifier|Qt::ShiftModifier);
        QApplication::sendEvent(passwordField,&key);
    };
    toggleFromKeyboard();check(passwordField->echoMode()==QLineEdit::Normal,"the eye action remains available from the focused field's keyboard shortcut");
    toggleFromKeyboard();check(passwordField->echoMode()==QLineEdit::Password,"the same shortcut conceals the password");
    int submissions=0;QString submittedAccount,submittedPassword;
    QObject::connect(login,&LoginWindow::login,login,[&](const QString &account,const QString &password,bool) {
        ++submissions;submittedAccount=account;submittedPassword=password;
    });
    login->findChild<QLineEdit *>("passwordLineEdit")->clear();signIn->click();
    check(!signIn->isEnabled() && submissions==0 && login->isVisible(),"empty credentials cannot submit or open another confirmation dialog");
    login->setDetail({},"nonempty");signIn->click();
    check(!signIn->isEnabled() && submissions==0,"an empty account also keeps sign-in disabled");
    const auto unicodeAccount=QString::fromUtf8("测试用户"),unicodePassword=QString::fromUtf8("päss word");
    login->setDetail(unicodeAccount,unicodePassword);signIn->click();
    check(submissions==1 && submittedAccount==unicodeAccount && submittedPassword==unicodePassword,
        "Unicode credentials submit once without a character-set warning or input rewriting");
    dialogs->closeCredentialPrompts();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    dialogs->requestPhoneNumber("86",{});
    auto *phone=window.findChild<QLineEdit *>("phoneNumberLineEdit");
    auto *country=phone->window()->findChild<QLineEdit *>("countryCodeLineEdit");
    auto *send=phone->window()->findChild<QDialogButtonBox *>()->button(QDialogButtonBox::Ok);
    check(!send->isEnabled() && !country->accessibleName().isEmpty(),"SMS waits for both fields and names the country code");
    phone->setText(" 1234567 ");country->setText(" ");
    check(!send->isEnabled(),"blank country code cannot start SMS verification");
    country->setText("86");
    switchLanguage("en");
    check(send->isEnabled() && send->text()=="Continue" && phone->text()==" 1234567 ","phone draft and submission survive translation");
    screenshot(phone->window(),"phone.png");
    int phoneSubmissions=0;
    QObject::connect(dialogs,&AuthDialogCoordinator::phoneNumberSubmitted,phone,[&](const QString &prefix,const QString &number,bool save) {
        if(prefix=="86" && number=="1234567" && !save) ++phoneSubmissions;
    });
    QKeyEvent enterPhone(QEvent::KeyPress,Qt::Key_Return,Qt::NoModifier);
    QApplication::sendEvent(phone,&enterPhone);
    check(phoneSubmissions==1 && !phone->window()->isVisible(),"Return submits the trimmed number once without opting into storage");
    QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    switchLanguage("zh_CN");
    dialogs->requestAuthentication({{"generation","1"},{"request_id","1"},{"challenge",QJsonObject{{"kind","sms"},{"can_skip_secondary_auth",true}}}},{});
    auto *code=window.findChild<QLineEdit *>("authCodeEdit");auto *skip=window.findChild<QCheckBox *>("skipSecondaryAuthCheckBox");code->setText("654321");skip->setChecked(true);
    switchLanguage("en");
    check(code->text()=="654321" && skip->isChecked() && code->window()->windowTitle()=="SMS code","active MFA translation preserves the code, choices and challenge window");
    check(code->window()->findChild<QDialogButtonBox *>()->button(QDialogButtonBox::Ok)->text()=="Verify",
        "the translated verification action remains descriptive");
    for (auto *button:code->window()->findChildren<QPushButton *>()) {
        QStyleOptionButton option;option.initFrom(button);
        const auto contents=button->style()->subElementRect(QStyle::SE_PushButtonContents,&option,button);
        auto text=button->text();text.remove('&');
        check(button->icon().isNull() && contents.width()>=button->fontMetrics().horizontalAdvance(text),
            "standard verification buttons use unclipped text without platform artwork");
    }
    screenshot(code->window(),"verification.png");
    dialogs->closeAuthentication();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    QPixmap image(40,24);image.fill(Qt::white);QByteArray png;QBuffer buffer(&png);check(buffer.open(QIODevice::WriteOnly) && image.save(&buffer,"PNG"),"prepare a bounded captcha fixture");
    auto *captcha=new GraphCaptchaWindow(&window);captcha->setGraph(png,true);captcha->show();
    auto *codeEdit=captcha->findChild<QLineEdit *>("codeEdit");
    codeEdit->setText("typed-code");
    switchLanguage("zh_CN");
    check(captcha->windowTitle()==QString::fromUtf8("图形验证码") && codeEdit->text()=="typed-code","captcha translation never reloads the image or clears entered text");
    check(QAccessible::queryAccessibleInterface(codeEdit)->text(QAccessible::Name)==captcha->findChild<QLabel *>("codeLabel")->text(),
        "the captcha input is announced with its translated prompt");
    screenshot(captcha,"captcha.png");
    captcha->setGraph(png,false);
    auto *canvas=captcha->findChild<QWidget *>("canvas");
    PresentationHelpers::activateWindow(captcha);
    waitForUi([&]{return canvas->hasFocus();});
    const auto frame=canvas->grab().toImage();
    int cursorPixels=0;
    for (int y=frame.height()/3;y<frame.height()*2/3;++y)
        for (int x=frame.width()/3;x<frame.width()*2/3;++x)
            if (frame.pixelColor(x,y).lightness()<130) ++cursorPixels;
    check(cursorPixels>=8,"keyboard position stays visible on a white image");
    auto *captchaActions=captcha->findChild<QDialogButtonBox *>();
    check(captchaActions->button(QDialogButtonBox::Reset)->text()==QStringLiteral("清空")
        && captchaActions->button(QDialogButtonBox::Reset)->accessibleName()==QStringLiteral("清空选点")
        && captchaActions->button(QDialogButtonBox::Ok)->text()==QString::fromUtf8("验证"),
        "image verification keeps distinct localized clear and submit actions");
    for (auto action : {QDialogButtonBox::Reset,QDialogButtonBox::Ok,QDialogButtonBox::Cancel}) {
        auto *button=captchaActions->button(action);
        check(!button->text().isEmpty() && button->icon().isNull() && !button->isFlat()
            && button->height()==captchaActions->button(QDialogButtonBox::Ok)->height(),
            "clear, submit and cancel share the same text button style");
    }
    screenshot(captcha,"captcha-points.png");
    captcha->setGraph({},true);
    QCoreApplication::processEvents();
    check(!codeEdit->isVisible() && !canvas->isVisible() && !captchaActions->button(QDialogButtonBox::Ok)->isVisible()
        && captchaActions->button(QDialogButtonBox::Cancel)->isVisible()
        && captcha->findChild<QLabel *>("codeLabel")->text().contains(QString::fromUtf8("加载失败")),
        "an unreadable image explains the failure immediately and offers cancellation");
    screenshot(captcha,"captcha-error.png");
    captcha->reject();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);switchLanguage("en");
    QTcpServer page;check(page.listen(QHostAddress::LocalHost),"listen on a temporary local sign-in fixture");
    QObject::connect(&page,&QTcpServer::newConnection,&page,[&] {
        while (auto *socket=page.nextPendingConnection()) {
            QObject::connect(socket,&QTcpSocket::readyRead,socket,[socket] {
                socket->readAll();const QByteArray html="<!doctype html><input id='typed' value='typed-value'>";
                socket->write("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: "+QByteArray::number(html.size())+"\r\n\r\n"+html);socket->disconnectFromHost();
            });
            QObject::connect(socket,&QTcpSocket::disconnected,socket,&QObject::deleteLater);
        }
    });
    const auto origin="http://127.0.0.1:"+QString::number(page.serverPort());
    auto *browser=new SsoLoginWebView(&window,QUrl(origin+"/passport/v1/auth/httpsOauth2"));browser->show();
    auto *view=browser->findChild<SignInBrowser *>();int loads=0;bool loaded=false;
    QObject::connect(view,&SignInBrowser::loadStarted,view,[&]{++loads;});
    QObject::connect(view,&SignInBrowser::loadFinished,view,[&](bool okay){check(okay,"load local browser translation fixture");loaded=true;});
    browser->setInitialUrl(QUrl(origin+"/page"));waitForUi([&]{return loaded;},UiWait::BrowserStartupTimeoutMs);
    switchLanguage("zh_CN");
    screenshot(browser,"server-sign-in-zh.png");
    switchLanguage("en");
    bool read=false;QString text;view->runJavaScript("document.querySelector('#typed').value",[&](const QVariant &value){text=value.toString();read=true;});waitForUi([&]{return read;});
    check(text=="typed-value" && loads==1 && browser->windowTitle()=="Server sign-in","language switching preserves the preset page without reloading it");
    screenshot(browser,"server-sign-in.png");
    browser->reject();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
}

static void controllerLanguageChangesPreserveData(MainWindow &window) {
    switchLanguage("en");
    QTemporaryDir directory;
    std::atomic<int> reads=0;
    ControllerSelectionCoordinator picker(&window,&window,directory.path(),[&] {
        if (++reads>=3) return EmbeddedCoreEngine::ControllerDiscovery{CoreEngine::RequestStatus::Success,{}};
        return EmbeddedCoreEngine::ControllerDiscovery{CoreEngine::RequestStatus::Success,
            {QJsonObject{{"name","Mihomo"},{"pid",1217},{"endpoint","http://127.0.0.1:31011"}}}};
    });
    int cancelled=0;
    picker.choose([&](auto result){if (!result) ++cancelled;},true);
    const auto controller=[&]{return window.findChild<QDialog *>("controllerSelectionDialog");};
    waitForUi([&]{return controller() && controller()->isVisible();});
    QPointer<QDialog> choice=controller();
    auto *instances=choice->findChild<QComboBox *>("controllerChoices");
    auto *endpoint=choice->findChild<QLineEdit *>("controllerAddress");
    auto *error=choice->findChild<QLabel *>("controllerError");
    auto *accept=choice->findChild<QDialogButtonBox *>()->button(QDialogButtonBox::Ok);
    auto *refresh=choice->findChild<QPushButton *>("refreshControllersButton");
    QCoreApplication::processEvents();
    screenshot(choice,"controllers.png");
    const int compactHeight=choice->height();
    instances->setCurrentIndex(instances->count()-1);
    endpoint->setText("http://example.invalid");
    accept->click();
    QCoreApplication::processEvents();
    screenshot(choice,"controller-manual.png");
    switchLanguage("zh_CN");
    check(choice->windowTitle()=="Clash 共存" && instances->currentText()=="输入本地地址…"
        && endpoint->text()=="http://example.invalid" && accept->text()=="保存" && !accept->isEnabled()
        && error->isVisible() && error->text().contains("本地地址") && refresh->text()=="刷新",
        "the controller picker translates the active error and retains the draft");
    QCoreApplication::processEvents();
    screenshot(choice,"controller-zh.png");
    endpoint->setText("http://127.0.0.1:31012");
    check(!error->isVisible() && accept->isEnabled(),"correcting an invalid address clears the error and allows submission");
    refresh->click();
    check(choice->isVisible() && !refresh->isEnabled() && !accept->isEnabled(),"refresh keeps the picker open and blocks stale submissions");
    waitForUi([&]{return choice && refresh->isEnabled();});
    check(accept->isEnabled() && endpoint->isVisible() && endpoint->text()=="http://127.0.0.1:31012",
        "refreshing candidates preserves manual input");
    switchLanguage("en");
    instances->setCurrentIndex(0);
    QCoreApplication::processEvents();
    check(!endpoint->isVisible() && choice->height()==compactHeight,"leaving manual input restores the compact height");
    instances->setCurrentIndex(1);
    refresh->click();
    waitForUi([&]{return choice && refresh->isEnabled();});
    check(instances->currentIndex()==-1 && !instances->placeholderText().isEmpty() && !accept->isEnabled(),
        "a disappeared controller cannot silently select another endpoint");
    refresh->click();
    choice->reject();
    waitForUi([&]{return !picker.isReading() && !choice;});
    check(cancelled==1,"cancel returns once without saving the manual address");
}

static void profileSetupLanguageChangesPreserveData(MainWindow &window) {
    QTimer unexpectedMessage;
    QObject::connect(&unexpectedMessage,&QTimer::timeout,[&] {
        for (auto *widget:QApplication::topLevelWidgets()) if(auto *box=qobject_cast<PromptDialog *>(widget);box && box->isVisible()) {
            std::cerr<<"Unexpected profile translation message: "<<box->text().toStdString()<<'\n';std::exit(1);
        }
    });unexpectedMessage.start(10);
    QTemporaryDir directory;QSettings settings(directory.filePath("profile.ini"),QSettings::IniFormat);
    DefaultSettings::reset(settings);
    settings.setValue("JustConnect/ServerAddress","vpn.example.invalid");
    settings.setValue("JustConnect/AuthID","opaque-method");
    settings.setValue("JustConnect/AllowUnverifiedNodes",true);
    settings.setValue("Credential/Username","stored-user");
    QSemaphore credentialRead;
    auto store=std::make_unique<MemoryCredentialStore>();
    store->beforeRead=[&] {
        check(credentialRead.tryAcquire(1,UiWait::OperationTimeoutMs),"release the delayed credential read");
        credentialRead.release();
    };
    CredentialAccess access(std::move(store));
    switchLanguage("en");
    QPointer<SettingWindow> editor=new SettingWindow(&window,&access,CredentialAccess::source(settings,{}));
    editor->resize(560,480);
    auto *scroll=editor->findChild<QScrollArea *>("loginTab");
    auto *user=editor->findChild<QLineEdit *>("usernameLineEdit");
    auto *secret=editor->findChild<QLineEdit *>("passwordLineEdit");
    secret->setFocus(); // Exercise a pending focus request below the first viewport.
    ScrollPaints editorPaints("loginTab");
    PresentationHelpers::activateWindow(editor);
    auto *clear=editor->findChild<QPushButton *>("clearCredentialButton");
    waitForUi([&]{return !editorPaints.offsets.isEmpty();});
    check(!clear->isEnabled() && editor->focusWidget()==scroll && !editorPaints.saveWasInactive,
        "first paint stays on the scroll surface and shows the primary Save action during credential loading");
    credentialRead.release();
    waitForUi([&]{return clear->isEnabled();});
    scroll->viewport()->repaint();
    check(std::all_of(editorPaints.offsets.cbegin(),editorPaints.offsets.cend(),[](int value){return value==0;})
        && std::all_of(editorPaints.contentPositions.cbegin(),editorPaints.contentPositions.cend(),[](int value){return value==0;}),
        "neither the scroll thumb nor the painted content moves during opening and credential loading");
    check(!editorPaints.horizontalBarPainted && scroll->horizontalScrollBar()->maximum()==0,
        "the connection form fits its viewport without a horizontal scrollbar from first paint");
    auto *bar=scroll->verticalScrollBar();
    check(bar->maximum()>0,"the editing fixture extends below the viewport");
    bar->setValue(bar->maximum());
    PresentationHelpers::activateWindow(editor);
    check(bar->value()==bar->maximum(),"activating an open editor preserves the user's scroll position");
    bar->setValue(0);
    auto *method=editor->findChild<QComboBox *>("authTypeComboBox");
    auto *show=secret->findChild<QAction *>("visibilityAction");
    const auto visibilityActions=secret->actions().size();
    const auto checkColumns=[&] {
        const auto originalSize=editor->size();editor->resize(800,originalSize.height());
        QCoreApplication::processEvents();QCoreApplication::sendPostedEvents(nullptr,QEvent::LayoutRequest);QCoreApplication::processEvents();
        auto *address=editor->findChild<QLineEdit *>("serverAddressLineEdit");
        const int column=address->mapTo(editor,QPoint()).x();
        const bool aligned=column==method->mapTo(editor,QPoint()).x() && column==user->mapTo(editor,QPoint()).x();
        if (!aligned) {
            qWarning()<<"Address, method and account positions"<<column<<method->mapTo(editor,QPoint())<<user->mapTo(editor,QPoint());
            if (const auto dir=qEnvironmentVariable("JC_UI_REPORT_DIR");!dir.isEmpty())
                editor->grab().save(QDir(dir).filePath("profile-columns-failed.png"));
        }
        check(aligned,
            "address, authentication and credential fields share a column across settings groups");
        editor->resize(originalSize);QCoreApplication::processEvents();
    };
    checkColumns();
    auto *key=editor->findChild<QLineEdit *>("totpSecretLineEdit");
    auto *keyVisibility=key->findChild<QAction *>("visibilityAction");keyVisibility->trigger();
    check(key->echoMode()==QLineEdit::Normal && secret->echoMode()==QLineEdit::Password,"password and authenticator-key visibility are independent");
    keyVisibility->trigger();
    user->setText("editor-user");secret->setText("editor-password");show->setChecked(true);
    editor->findChild<QPlainTextEdit *>("domainDnsRulesEdit")->setPlainText("service.example.invalid");
    const auto methodValue=method->currentData();auto *currentContent=scroll->widget();
    switchLanguage("zh_CN");
    checkColumns();
    check(secret->actions().size()==visibilityActions && show->text()==QString::fromUtf8("隐藏")
        && !show->shortcut().isEmpty() && !secret->accessibleDescription().isEmpty(),
        "language changes keep one trailing visibility action, its state and keyboard description");
    check(editor->windowTitle()==QString::fromUtf8("连接配置") && scroll->widget()==currentContent
        && !editor->findChild<QComboBox *>("languageComboBox")
        && editor->findChild<QPushButton *>("saveProfileButton")->text()==QString::fromUtf8("保存")
        && editor->findChild<QPushButton *>("dismissSettingsButton")->text()==QString::fromUtf8("取消")
        && editor->findChild<QPushButton *>("loadAuthQueryButton")->text()==QString::fromUtf8("获取")
        && method->currentData()==methodValue && editor->findChild<QPlainTextEdit *>("domainDnsRulesEdit")->toPlainText()=="service.example.invalid" && secret->text()=="editor-password"
        && user->text()=="editor-user" && show->isChecked() && secret->echoMode()==QLineEdit::Normal,
        "profile editor translation preserves its tab, method identity, probe target and secret draft");
    const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
    if(!report.isEmpty())check(editor->grab().save(QDir(report).filePath("profile-editor.png")),"save synthetic native profile editor screenshot");
    switchLanguage("en");
    editor->findChild<QPushButton *>("saveProfileButton")->click();
    waitForUi([&]{return !editor || !editor->isSaving();});
    check(settings.value("JustConnect/AuthID")=="opaque-method" && settings.value("Credential/Username")=="editor-user"
        && settings.value(DefaultSettings::DomainDnsRules)=="service.example.invalid",
        "saving a translated draft preserves the opaque authentication identity and actual field values");
    QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
}

#ifdef Q_OS_MACOS
bool hasBlendedNativeFrame(QWidget &widget, bool isHome = false);

static void waitForBlendedNativeFrame(QWidget &widget, bool isHome = false)
{
    // Cocoa reports safe-area changes on the next run-loop pass.
    UiWait::until(__FILE__,__LINE__,[&] {return hasBlendedNativeFrame(widget,isHome);});
}
#endif

static void aboutDialog(MainWindow &window)
{
    QTimer::singleShot(0,&window,[] {
        auto *about = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        check(about && about->objectName() == "aboutDialog","About opens from the application menu");
#ifdef Q_OS_MACOS
        waitForBlendedNativeFrame(*about);
#endif
        const bool chinese=ApplicationLanguage::instance().current()=="zh_CN";
        const auto *version=about->findChild<QLabel *>("aboutVersion");
        check(version && !QApplication::applicationVersion().isEmpty()
            && version->text()==(chinese ? "版本 " : "Version ")+QApplication::applicationVersion()
            && version->textInteractionFlags().testFlag(Qt::TextSelectableByKeyboard),
            "About displays the actual build version in the current language and permits keyboard selection");
        for (const auto name : {"aboutAppName","aboutVersion","aboutCredit"}) {
            auto *label = about->findChild<QLabel *>(name);
            check(label && about->contentsRect().contains(label->geometry())
                && label->size().expandedTo(label->sizeHint())==label->size(),"About text fits below the native controls");
        }
        screenshot(about,chinese ? "about-zh.png" : "about.png");
        about->reject();
    });
    window.findChild<QAction *>("aboutAction")->trigger();
}

#ifdef Q_OS_MACOS
static void nativeDialogChrome(MainWindow &window)
{
    using PresentationHelpers::PromptDialog;
    PromptDialog prompt(&window,"Clear authentication cache","Clear the saved sign-in?",PromptDialog::Tone::Question,"Clear",true);
    prompt.show();
    waitForBlendedNativeFrame(prompt);
    check(prompt.accessibleName() == "Clear authentication cache","confirmation keeps the accessible heading");
    prompt.reject();
    PresentationHelpers::UpdateProgressDialog progress(&window);
    progress.show();
    waitForBlendedNativeFrame(progress);
    progress.reject();
}
#endif

static void nativeHome(MainWindow &window, ApplicationLogger &logger) {
    auto *details=window.findChild<ConnectionDetailsDialog *>();
    check(details && details->isWindow() && !details->isVisible()
        && !details->findChild<QPlainTextEdit *>() && !details->findChild<QTreeWidget *>(),
        "home starts without building the log editor and report tables");
    emit logger.entryAdded("Before details\nSecond startup line");
    auto *session=window.findChild<ConnectionSession *>();
    const auto state=session->state();
    auto *tray=window.findChild<QSystemTrayIcon *>();
    for (int i=0;i<2;++i) {
        window.hide();
        emit tray->messageClicked();
        check(window.isVisible(),"each tray notification click restores the window");
    }
#ifdef Q_OS_MACOS
    check(QApplication::windowIcon().isNull() && window.windowIcon().isNull(),
        "macOS leaves the bundled Dock icon in control");
    const auto connectedMark=QIcon(":/resource/tray-link-ready.svg").pixmap(24,24).toImage();
    check(tray->icon().isMask() && !tray->icon().pixmap(24,24).isNull()
        && !connectedMark.isNull() && connectedMark!=tray->icon().pixmap(24,24).toImage(),
        "macOS uses adaptive template artwork with a distinct connected mark");
    auto *trayMenu=tray->contextMenu();
    auto *showWindow=window.findChild<QAction *>("trayShowAction");
    check(trayMenu && trayMenu->actions().contains(showWindow),"macOS binds the native tray menu and its show-window action");
    window.hide();
    emit tray->activated(QSystemTrayIcon::Trigger);
    emit tray->activated(QSystemTrayIcon::Context);
    emit tray->activated(QSystemTrayIcon::Unknown);
    check(!window.isVisible(),"macOS menu activation never opens the main window");
    emit qApp->applicationStateChanged(Qt::ApplicationActive);
    check(window.isVisible(),"Dock reopen restores the window even when the application is already active");
    window.hide();
    showWindow->trigger();
    check(window.isVisible(),"the tray menu opens the main window on explicit request");
#else
    const auto mark=QIcon(":/resource/icon.svg").pixmap(24,24).toImage();
    check(!mark.isNull() && window.windowIcon().pixmap(24,24).toImage()==mark,"the Windows window uses the standard link artwork");
    check(tray->icon().pixmap(24,24).toImage()==mark,"the tray uses the colored link artwork");
    window.hide();
    emit tray->activated(QSystemTrayIcon::Context);
    check(!window.isVisible() && tray->contextMenu(),"Windows secondary activation stays in the tray menu");
    emit tray->activated(QSystemTrayIcon::Trigger);
    check(window.isVisible(),"Windows primary tray activation opens the window");
#endif
    auto *appMenu=window.findChild<QToolButton *>("applicationMenuButton")->menu();
    auto *connections=window.findChild<QToolButton *>("profileMenuButton")->menu();
    check(appMenu->actions() == QList<QAction *>{window.findChild<QAction *>("checkUpdateAction"),
        window.findChild<QAction *>("aboutAction")}, "the home app menu contains only updates and About");
    check(connections->actions().contains(window.findChild<QAction *>("clearAuthenticationCacheAction"))
        && connections->actions().contains(window.findChild<QAction *>("clearClientDataAction")),
        "connection cache actions are accessible directly from home");
    const auto connectionActions = connections->actions();
    check(connectionActions.first()->isChecked()
        && connectionActions.first()->text()=="Fudan"
        && std::none_of(connectionActions.cbegin(), connectionActions.cend(), [](QAction *action) { return action->menu(); }),
        "the selected Fudan connection appears first and every management action is directly reachable");
    check(!window.findChild<QLabel *>("applicationNameLabel"),"home does not duplicate the native app identity");
    check(window.findChild<QPushButton *>("connectButton")->isVisible() && qApp->styleHints()->colorScheme()!=Qt::ColorScheme::Dark,
        "redesigned home retains one accessible main action and the light appearance");
    window.findChild<QPushButton *>("detailsButton")->click();QCoreApplication::processEvents();
    auto *log=details->findChild<QTextEdit *>("logView");
    auto *networkProtection = window.findChild<QAction *>("inspectNetworkAction");
    check(!appMenu->actions().contains(networkProtection) && networkProtection->icon().isNull()
        && window.findChild<QMenu *>("fileMenu")->actions().contains(networkProtection)
        && networkProtection->text() == window.findChild<QPushButton *>("diagnosticRulesButton")->text(),
        "network protection remains in details and the icon-free File menu");
    check(details->findChild<QLabel *>("profileDetailLabel")->text().contains("vpn.fudan.edu.cn"),
        "first open displays the existing profile");
    check(details->isVisible() && !log->isVisible() && session->state()==state,"details opens its overview without exposing the live log or changing the session");
    check(!window.testAttribute(Qt::WA_TranslucentBackground)
        && !details->testAttribute(Qt::WA_TranslucentBackground)
        && window.grab().toImage().pixelColor(8,8).alpha()==255,
        "home and details have opaque surfaces");
    auto *reportView=details->findChild<QTreeWidget *>("diagnosticReport");
    check(!reportView->hasFocus() && !details->findChild<QLabel *>("versionLabel"),
        "overview opens without a focused diagnostics cell or version footer");
    auto *detailTabs=details->findChild<QTabWidget *>("detailsTabs");
    check(detailTabs && detailTabs->count()==3 && !details->findChild<QPushButton *>("proxyButton"),"details separates overview, access path and logs and has no manual proxy action");
    // Capture the resting icon before the first copy can start its confirmation animation.
    auto *copyLog = details->findChild<QPushButton *>("copyLogPushButton");
    const auto copyIcon=copyLog->icon();
    check(copyConnectionLog(details).contains("DNS sources: Unknown") && !window.findChild<QPushButton *>("refreshDiagnosticsButton")->isEnabled(),
        "offline diagnostics copy real unknown states and do not offer network refresh");
    window.findChild<QPushButton *>("diagnosticRulesButton")->click();
    auto *rules=window.findChild<NetworkPolicyWindow *>();
    check(rules && rules->isVisible(),"diagnostics reuse the original policy and DNS detail window");
    rules->close();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    const auto detailsReport=qEnvironmentVariable("JC_UI_REPORT_DIR");
    if (!detailsReport.isEmpty()) check(details->grab().save(QDir(detailsReport).filePath("diagnostics.png")),"save the native diagnostic layout");
    detailTabs->setCurrentWidget(details->findChild<QWidget *>("logsTab"));check(log->isVisible(),"the bounded log is available in one tab change");
    const auto offlineLog=QApplication::clipboard()->text();
    check(offlineLog.startsWith("JustConnect") && offlineLog.count(ConnectionDiagnostics::environment())==1
        && offlineLog.contains("Before details\nSecond startup line") && log->toPlainText().contains("Before details\nSecond startup line"),
        "the first copy includes one environment header and entries received before opening details");
    const QString warning="[WARNING] 2026/12/20 17:02:17.213 connection=58f353c7 event=disconnect.wait network=released core=stopping core_step=closing_listeners elapsed_ms=3004";
    emit logger.entryAdded(warning);
    check(copyConnectionLog(details).endsWith(warning) && log->toPlainText().contains("17:02:17.213  WARN")
        && log->toPlainText().contains("disconnect.wait") && !log->toPlainText().contains("connection=58f353c7"),
        "the compact log preserves the original timestamp, connection ID and recovery step on copy");
    QCoreApplication::processEvents();
    const auto message=log->document()->find("disconnect.wait");
    const auto *layout=message.block().layout();
    const auto offset=message.selectionStart()-message.block().position();
    check(layout->lineCount()>1 && qAbs(layout->lineAt(0).cursorToX(offset)-layout->lineAt(1).x())<2,
        "a long log entry wraps under the message and leaves the time and level columns clear");
    const auto *refresh=window.findChild<QPushButton *>("refreshDiagnosticsButton");
    for (const auto *name:{"openLogPushButton","copyLogPushButton","clearLogPushButton"}) {
        const auto *button=window.findChild<QPushButton *>(name);
        check(!button->isDefault() && !button->isFlat() && !button->text().isEmpty() && !button->icon().isNull()
            && button->iconSize()==refresh->iconSize() && button->height()==refresh->height()
            && button->width()>=button->sizeHint().width(),"log actions match the overview and never become the default action");
    }
    if (!detailsReport.isEmpty()) check(details->grab().save(QDir(detailsReport).filePath("details-logs.png")),"save the native log layout and toolbar");
    if(!detailsReport.isEmpty() && QGuiApplication::platformName()=="windows") {
        const auto captureMenu=[&](QMenu *menu,const QString &name) {
            menu->popup(details->mapToGlobal(QPoint(24,80)));waitForUi([&]{return menu->isVisible();});
            menu->setActiveAction(menu->actions().first());QCoreApplication::processEvents();
            check(menu->grab().save(QDir(detailsReport).filePath(name)),"save compact neutral menu styling");menu->hide();
        };
        captureMenu(appMenu,"application-menu.png");
        captureMenu(tray->contextMenu(),"tray-menu.png");
        captureMenu(window.findChild<QToolButton *>("profileMenuButton")->menu(),"profile-menu.png");
    }
    emit session->diagnostic("authentication_started");
    check(reportView->findItems("Sign-in started", Qt::MatchExactly, 1).isEmpty(),
        "the hidden overview does not render incoming diagnostics");
    detailTabs->setCurrentIndex(0);
    const auto steps=reportView->findItems("Sign-in started", Qt::MatchExactly, 1);
    check(steps.size()==1 && steps.first()->toolTip(1).contains("authentication_started")
        && steps.first()->data(1,Qt::AccessibleDescriptionRole)=="authentication_started",
        "opening the overview immediately renders the latest diagnostics");
    const QPersistentModelIndex stepIndex=reportView->indexFromItem(steps.first(),1);
    int stepChanges=0;
    const auto observeStep=QObject::connect(reportView->model(),&QAbstractItemModel::dataChanged,
        [&](const QModelIndex &first,const QModelIndex &){ if (first==stepIndex) ++stepChanges; });
    emit session->diagnostic("manifest_cached");
    QObject::disconnect(observeStep);
    check(stepChanges==0 && stepIndex.data(Qt::ToolTipRole)=="Sign-in started · authentication_started",
        "adding a notice leaves the previous step and its diagnostic code intact");
    emit session->diagnostic("transport_connected");
    check(stepIndex.data(Qt::ToolTipRole)=="Tunnel established · transport_connected"
        && stepIndex.data(Qt::AccessibleDescriptionRole)=="transport_connected",
        "a changed step updates the visible and accessible descriptions together");
    detailTabs->setCurrentWidget(details->findChild<QWidget *>("logsTab"));
    check(!log->toPlainText().contains("QFont::setPointSize: Point size <= 0"),
        "drawing the home and menus does not pass an invalid point size to Qt");
    auto *clearLog = window.findChild<QPushButton *>("clearLogPushButton");
    const auto previousLog=copyConnectionLog(details);
    emit logger.entryAdded("Queued <first>\nQueued second");
    emit logger.entryAdded("Queued third");
    copyLog->click();
    check(QApplication::clipboard()->text()==previousLog+"\nQueued <first>\nQueued second\nQueued third"
        && log->toPlainText().endsWith("Queued <first>\nQueued second\nQueued third"),
        "the view and copy include pending entries as literal text in arrival order");
    QPushButton confirmation;
    PresentationHelpers::setButtonIcon(&confirmation,":/resource/check.svg");
    const auto checkIcon=confirmation.icon();
    const auto iconMatches = [](const QPushButton *button, const QIcon &icon) {
        return button->icon().pixmap(button->iconSize()).toImage() == icon.pixmap(button->iconSize()).toImage();
    };
    waitForUi([&]{return iconMatches(copyLog, checkIcon);});
    copyLog->click();
    check(iconMatches(copyLog, checkIcon), "repeated copying keeps the confirmation visible");
    waitForUi([&]{return iconMatches(copyLog, copyIcon);});
    emit logger.entryAdded("Cleared before flush");
    clearLog->click();
    for (int i=0;i<1003;++i) emit logger.entryAdded(QString::number(i));
    waitForUi([&]{return log->toPlainText().endsWith("\n1002");});
    const auto bounded=copyConnectionLog(details);
    check(log->document()->blockCount()==1000 && log->toPlainText().startsWith("3\n")
        && bounded.endsWith("\n\n"+log->toPlainText()) && !bounded.contains("Cleared before flush") && !bounded.contains(warning),
        "the live log discards cleared entries and keeps the latest 1000 lines across batches");
    auto *scroll=log->verticalScrollBar();
    check(scroll->maximum()>0 && scroll->value()==scroll->maximum(),"the live log follows new entries");
    log->setTextCursor(log->document()->find("486"));
    details->reject();QCoreApplication::processEvents();
    check(window.isVisible() && !details->isVisible() && session->state()==state,"closing details preserves the accessible home and connection");
    emit logger.entryAdded("While closed\nSecond hidden line");
    QCoreApplication::processEvents();
    check(log->toPlainText().endsWith("\n1002"),"hidden log updates do not touch the text document");
    for (int i=0;i<2;++i) {
        window.findChild<QPushButton *>("detailsButton")->click();QCoreApplication::processEvents();
        check(details->isVisible() && detailTabs->currentIndex()==0
            && session->state()==state,"reopening details resets its tab and preserves its log and session");
        detailTabs->setCurrentWidget(details->findChild<QWidget *>("logsTab"));
        check(log->document()->blockCount()==1000 && log->toPlainText().startsWith("5\n")
            && log->toPlainText().endsWith("While closed\nSecond hidden line"),
            "opening the log displays the newest lines in order within the document limit");
        check(log->textCursor().selectedText()=="486" && scroll->value()<scroll->maximum(),
            "incoming logs preserve the selection and do not scroll past an older entry under review");
        details->reject();QCoreApplication::processEvents();
    }
    ScrollPaints editorPaints("loginTab");
    auto *profileMenu=window.findChild<QToolButton *>("profileMenuButton")->menu();
    profileMenu->popup(window.mapToGlobal(QPoint(24,60)));
    profileMenu->setActiveAction(window.findChild<QAction *>("settingAction"));
    QKeyEvent openEditor(QEvent::KeyPress,Qt::Key_Return,Qt::NoModifier);
    QCoreApplication::sendEvent(profileMenu,&openEditor);
    auto *initial = window.findChild<SettingWindow *>();
    check(initial && initial->isVisible(), "the first connection can be edited directly");
    auto *address = initial->findChild<QLineEdit *>("serverAddressLineEdit");
    auto *method = initial->findChild<QComboBox *>("authTypeComboBox");
    check(address->text() == "vpn.fudan.edu.cn" && address->isReadOnly()
        && method->currentData() == "httpsOauth2" && method->currentText()=="Fudan UIS"
        && method->count()==1 && initial->findChild<QPushButton *>("loadAuthQueryButton")->text()=="Load"
        && !initial->findChild<QLineEdit *>("totpSecretLineEdit")->isVisibleTo(initial)
        && !initial->findChild<QPushButton *>("cancelAuthQueryButton")->isVisibleTo(initial)
        && !initial->findChild<QComboBox *>("profileKindComboBox"),
        "Fudan has a fixed server and Web sign-in, with no second connection selector");
    auto *editorScroll = initial->findChild<QScrollArea *>("loginTab");
    waitForUi([&] { return !editorPaints.offsets.isEmpty()
        && initial->findChild<QPushButton *>("saveProfileButton")->isEnabled(); });
    check(editorScroll->verticalScrollBar()->value() == 0
        && std::all_of(editorPaints.offsets.cbegin(), editorPaints.offsets.cend(), [](int value) { return value == 0; })
        && std::all_of(editorPaints.contentPositions.cbegin(),editorPaints.contentPositions.cend(),[](int value){return value==0;}),
        "the connection editor stays at the top from its first paint through credential loading");
    check(!editorPaints.horizontalBarPainted && !editorPaints.saveWasInactive,
        "the Fudan editor opens without a horizontal scrollbar and with Save as the primary action");
    auto *editorBar=editorScroll->verticalScrollBar();
    const auto scrollbarX=editorBar->mapTo(initial,QPoint()).x();
    check(editorBar->isVisible() && initial->width()-(scrollbarX+editorBar->width())<=10
        && scrollbarX-(address->mapTo(initial,QPoint()).x()+address->width())>=12,
        "the vertical scrollbar sits near the window edge with a gutter beside the fields");
    if (const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR"); !report.isEmpty()) {
        check(initial->grab().save(QDir(report).filePath("fudan-editor.png")),"save the native Fudan editor screenshot");
        editorScroll->ensureWidgetVisible(method);
        method->showPopup();
        waitForUi([&]{return method->view()->isVisible();});
        check(method->view()->window()->grab().save(QDir(report).filePath("fudan-sign-in-picker.png")),
            "save the native menu for a named sign-in method");
        method->hidePopup();
    }
    auto *importButton = initial->findChild<QPushButton *>("importPushButton");
    const auto importButtonHeight = importButton->sizeHint().height();
    const auto importButtonIconSize = importButton->iconSize();
    initial->reject();
    QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    check(session->state()==state, "opening and cancelling the editor does not start a session");
    auto *gear=window.findChild<QToolButton *>("preferencesButton");
    check(!gear->menu(),"the settings gear opens settings without an extra menu layer");
    ScrollPaints preferencesPaints("applicationSettingsScroll");
    gear->click();
    auto *settings=window.findChild<QDialog *>("applicationSettingsDialog");
    check(settings && settings->isVisible() && !qobject_cast<SettingWindow *>(settings)
        && !settings->findChild<QLineEdit *>("serverAddressLineEdit"),"the gear opens application settings with a separate responsibility");
    auto *controllerButton = settings->findChild<QPushButton *>("controllerSettingsButton");
    const auto choices=settings->findChildren<QComboBox *>();
    const auto choicePositions=[&] {
        QList<QPoint> positions;
        for (auto *choice:choices)
            positions.append(choice->mapTo(settings,QPoint()));
        positions.append(controllerButton->mapTo(settings,QPoint()));
        return positions;
    };
    const auto openingPositions=choicePositions();
    QCoreApplication::processEvents();
    check(controllerButton->sizeHint().height() == importButtonHeight
        && controllerButton->iconSize() == importButtonIconSize,
        "controller selection and import use the same compact button metrics");
    auto *preferencesScroll = settings->findChild<QScrollArea *>("applicationSettingsScroll");
    waitForUi([&] { return !preferencesPaints.offsets.isEmpty()
        && preferencesScroll->verticalScrollBarPolicy() == Qt::ScrollBarAsNeeded; });
    check(openingPositions==choicePositions(),"settings controls stay in place from opening through first paint");
    if (preferencesPaints.barPainted)
        std::cerr << "Preferences viewport: " << preferencesScroll->viewport()->height()
                  << ", content: " << preferencesScroll->widget()->height()
                  << ", range: " << preferencesScroll->verticalScrollBar()->maximum() << '\n';
    check(!preferencesPaints.barPainted && !preferencesPaints.horizontalBarPainted,
        "application settings paint without a temporary scrollbar");
    check(std::all_of(preferencesPaints.contentPositions.cbegin(),preferencesPaints.contentPositions.cend(),[](int value){return value==0;}),
        "application settings paint from the top before the scrollbar policy settles");
    settings->resize(320, 360);
    waitForUi([&] { return preferencesScroll->verticalScrollBar()->isVisible(); });
    if (const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR"); !report.isEmpty())
        check(settings->grab().save(QDir(report).filePath("settings-compact.png")),"save narrow preferences");
    auto *preferencesBar=preferencesScroll->verticalScrollBar();
    check(settings->width()-(preferencesBar->mapTo(settings,QPoint()).x()+preferencesBar->width())<=10,
        "application settings use the same scrollbar inset when they need to scroll");
    check(choices.size()==2,"both preference fields remain available in a narrow window");
    auto *viewport=preferencesScroll->viewport();
    for (int width=320;width<=416;width+=8) {
        settings->resize(width,360);
        QCoreApplication::processEvents();
        const int left=choices.first()->mapTo(viewport,QPoint()).x();
        for (auto *choice:choices) {
            const auto x=choice->mapTo(viewport,QPoint()).x();
            check(x>=0 && x+choice->width()<=viewport->width() && choice->width()>=choice->sizeHint().width()
                && choice->parentWidget()->contentsRect().contains(choice->geometry()) && x==left,
                "preferences keep both choices aligned and fully inside their group while wrapping");
        }
    }
    settings->reject();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    window.findChild<QAction *>("settingAction")->trigger();
    auto *editor=window.findChild<SettingWindow *>();
    check(editor && editor->isVisible() && !editor->findChild<QComboBox *>("languageComboBox")
        && !window.findChild<QDialog *>("applicationSettingsDialog"),
        "the preset menu opens a separate connection editor without application preferences");
    editor->reject();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
    if (!report.isEmpty()) check(window.grab().save(QDir(report).filePath("home.png")),"save actual Qt home screenshot");
    const auto original=window.size(),minimum=window.minimumSize();
    auto *button=window.findChild<QPushButton *>("connectButton");
    auto *detailsButton=window.findChild<QPushButton *>("detailsButton");
    const auto checkActions=[&] {
        const QRect actionRect(button->mapTo(&window,QPoint()),button->size());
        const QRect detailsRect(detailsButton->mapTo(&window,QPoint()),detailsButton->size());
        const auto center=window.rect().center().x();
        check(window.rect().contains(actionRect) && button->height()>=44 && button->width()>=button->sizeHint().width()
            && qAbs(actionRect.center().x()-center)<=1 && actionRect.width()>detailsRect.width(),
            "the primary action stays centered and fits its entire caption");
        check(window.rect().contains(detailsRect) && detailsRect.top()-actionRect.bottom()>8
            && detailsRect.height()>=36 && detailsRect.width()>=detailsButton->sizeHint().width()
            && qAbs(detailsRect.center().x()-center)<=1,
            "Details has its own centered target below the main action");
        if (window.height()>=460)
            check(window.rect().bottom()-detailsRect.bottom()>=28,
                "Details leaves breathing room at the bottom of a full-height window");
    };
    checkActions();
    // Exercise the 267px width before another Cocoa resize rounds 400.5 physical pixels at 150%.
    window.setMinimumWidth(267);
    window.resize(267,460);QCoreApplication::processEvents();
    if (!report.isEmpty()) check(window.grab().save(QDir(report).filePath("home-constrained.png")),"capture constrained actions");
    check(window.width()==267,"exercise the initial scaled window width");
    checkActions();
    for (const auto *language : {"zh_CN","en"}) {
        check(ApplicationLanguage::instance().savePreferences(language,SavedConnectionStore().closeToTray()),
            "switch the constrained window language");
        for (const auto *caption : {"Disconnect","Disconnecting…","Retry recovery","Connect"}) {
            button->setText(QCoreApplication::translate("ConnectionUiController",caption));
            QCoreApplication::processEvents();
            checkActions();
        }
    }
    window.setMinimumHeight(334);
    window.resize(267,334);QCoreApplication::processEvents();
    checkActions();
    if (!report.isEmpty()) check(window.grab().save(QDir(report).filePath("home-short.png")),"capture the scaled short window");
    window.setMinimumSize(minimum);
    window.resize(320,460);QCoreApplication::processEvents();
    check(window.width()==320,"compact home keeps its width at 320 logical pixels");
    checkActions();
    check(detailsButton->text()=="Details" && button->icon().isNull() && !detailsButton->icon().isNull()
        && detailsButton->isFlat() && !button->isFlat() && !detailsButton->toolTip().isEmpty()
        && !detailsButton->accessibleName().isEmpty(),"only the main action has a filled surface and Details keeps its accessible label");
    auto *profile=window.findChild<QToolButton *>("profileMenuButton");
    check(profile->width()<=profile->sizeHint().width()+1,
        "the preset selector uses its natural width instead of stretching toward the settings gear");
    const auto profileName=profile->text();
    profile->setText("X");QCoreApplication::processEvents();const auto shortWidth=profile->width();
    profile->setText("A longer preset");QCoreApplication::processEvents();
    check(profile->width()>shortWidth,"the preset selector adapts its width to its caption");
    const auto longName=QString(64,QChar('W'));
    profile->setText(longName);QCoreApplication::processEvents();window.resize(320,460);QCoreApplication::processEvents();
    check(window.width()==320 && profile->text()==longName && profile->width()<=window.width(),
        "a long profile name must keep its full value without expanding the compact window");
    profile->setText(profileName);QCoreApplication::processEvents();
    PresentationHelpers::activateWindow(&window);
    window.centralWidget()->setFocus();
    waitForUi([&]{return QApplication::focusWidget()==window.centralWidget();});
    QKeyEvent tab(QEvent::KeyPress,Qt::Key_Tab,Qt::NoModifier);
    QApplication::sendEvent(window.centralWidget(),&tab);
    check(button->hasFocus(),"the first Tab from the home surface reaches Connect");
    profile->setFocus();
    waitForUi([&]{return QApplication::focusWidget()==profile;});
    for (int i=0;i<16 && QApplication::focusWidget()!=button;++i) {
        auto *focused=QApplication::focusWidget();check(focused,"home keeps an accessible keyboard focus");
        QApplication::sendEvent(focused,&tab);
    }
    check(QApplication::focusWidget()==button,"Tab navigation reaches the main connection action without opening details");
    if (!report.isEmpty()) check(window.grab().save(QDir(report).filePath("home-320.png")),"save narrow Qt screenshot");
    QApplication::sendEvent(button,&tab);
    check(detailsButton->hasFocus(),"the secondary action follows the main action by keyboard");
    for (auto type:{QEvent::KeyPress,QEvent::KeyRelease}) {
        QKeyEvent space(type,Qt::Key_Space,Qt::NoModifier);
        QApplication::sendEvent(detailsButton,&space);
    }
    check(details->isVisible() && session->state()==state,"Space opens Details without connecting");
    details->reject();
    window.resize(original);
}

int main(int argc,char **argv) {
    QTemporaryDir home;
#if defined(Q_OS_LINUX)
    if (argc==1) qputenv("HOME",home.path().toUtf8());
#elif defined(Q_OS_WIN)
    if (argc==1) qputenv("APPDATA",home.path().toUtf8());
#endif
    QApplication app(argc,argv);
#ifdef Q_OS_UNIX
    if (app.arguments().contains("--external-signal")) {
        QProcess child;child.start(app.applicationFilePath(),{"--wait-for-signal"});
        check(child.waitForStarted(10000),"external signal child startup");
        QByteArray output;
        while (!output.contains("READY") && child.waitForReadyRead(10000)) output+=child.readAllStandardOutput();
        check(output.contains("READY"),"external signal child must be ready before termination");
        check(::kill(pid_t(child.processId()),SIGTERM)==0,"send an actual host termination signal");
        check(child.waitForFinished(10000) && child.exitStatus()==QProcess::NormalExit && child.exitCode()==0,
            "external SIGTERM must complete ordered shutdown without a crash");
        return 0;
    }
#endif
    QApplication::setApplicationName("JustConnect-window-test-"+QUuid::createUuid().toString(QUuid::Id128));
    QApplication::setApplicationDisplayName("JustConnect");
    QApplication::setApplicationVersion(PROJ_VER);
    QStandardPaths::setTestModeEnabled(true);
#if defined(Q_OS_LINUX) || defined(Q_OS_WIN)
    if (argc==1) {
#ifdef Q_OS_WIN
        const auto root=qEnvironmentVariable("APPDATA");
#else
        const auto root=QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
#endif
        check(home.isValid() && (root==home.path() || root.startsWith(home.path()+"/")),"Verge test data stays in an isolated directory");
        QDir verge(QDir(root).filePath("io.github.clash-verge-rev.clash-verge-rev"));
        check(verge.mkpath("profiles"),"create the test Verge directory");
        for(const auto *name:{"profiles.yaml","profiles/Script.js"}) {
            QFile file(verge.filePath(name));
            check(file.open(QIODevice::WriteOnly|QIODevice::NewOnly),"create an isolated Verge profile");
        }
    }
#endif
    const auto configRoot=QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    QTemporaryDir folder;
    ApplicationLogger logger;ApplicationLogFile log(folder.filePath("app.log"));
#if defined(Q_OS_LINUX)
    // The offscreen platform plugin warns on every unsupported window operation; keep that
    // chatter out of the log window while forwarding every other message to the logger.
    // Installed after ApplicationLogger so this filter sits at the head of the chain.
    static QtMessageHandler platformNoisePrevious = nullptr;
    platformNoisePrevious = qInstallMessageHandler([](QtMsgType type,const QMessageLogContext &context,const QString &message) {
        if (type==QtWarningMsg && message.contains(QLatin1String("This plugin does not support"))) return;
        if (platformNoisePrevious) platformNoisePrevious(type,context,message);
    });
#endif
    const auto startup=app.arguments().value(1);
    const bool afterUpdate=UpdateInstaller::isRestartOption(startup) || startup==UpdateInstaller::FailedOption;
    if (!afterUpdate)
        check(SavedConnectionStore().setCheckUpdatesAtStartup(false),"keep window tests independent of GitHub");
#if defined(Q_OS_WIN) && defined(JC_SHARED_LIBRARY)
    if (app.arguments().contains("--native-startup")) {
        const auto module = QStringLiteral(JC_SHARED_LIBRARY).toStdWString();
        const auto unloaded = [&] { return !GetModuleHandleW(module.c_str()); };
        check(unloaded(),"startup fixture must begin without the core DLL");
        {
            MainWindow window(&logger,&log);
            QCoreApplication::processEvents();
            check(window.isVisible() && unloaded(),"showing the real home window does not load the core DLL");
            QTimer::singleShot(0,&window,&MainWindow::gracefullyQuit);
            QTimer::singleShot(5000,&window,[] {check(false,"idle startup fixture did not quit");});
            check(app.exec()==0 && unloaded(),"idle shutdown does not load the core DLL");
        }
        check(QDir(configRoot).removeRecursively(),"isolated startup-test settings cleanup");
        return 0;
    }
#endif
    if (startup=="--update-quit") {
        bool settled=false;
        {
            MainWindow window(&logger,&log,nullptr,[](CoreEngine *,NetworkPolicySession *) -> NetworkAccess * { return nullptr; });
            PresentationHelpers::UpdateProgressDialog progress(&window);
            progress.setModal(true);
            progress.show();
            progress.prepareToInstall();
            check(!progress.close(),"preparing an update must resist user cancellation");
            QObject::connect(&window,&MainWindow::shutdownSettled,&window,[&](bool ok) {settled=ok;});
            QTimer::singleShot(0,&window,&MainWindow::gracefullyQuit);
            QTimer::singleShot(10000,&window,[] {check(false,"preparing an update blocked process exit");});
            check(app.exec()==0 && settled,"the installer must see the app exit after ordered cleanup");
        }
        check(QDir(configRoot).removeRecursively(),"clean the isolated update exit profile");
        return 0;
    }
    if (afterUpdate) {
        QApplication::setApplicationVersion("0.1.0");
        SavedConnectionStore store;
        QSettings profile(store.connectionPath(""),QSettings::IniFormat);
        profile.setValue("Common/ConnectAfterStart",true);
        profile.setValue("Common/NeedsConfiguration",true);
        profile.sync();
        check(store.setCheckUpdatesAtStartup(true) && store.setSilentStartEnabled(true),"seed update startup preferences");
        {
            MainWindow window(&logger,&log,nullptr,[](CoreEngine *,NetworkPolicySession *) -> NetworkAccess * { return nullptr; });
            auto *editor=window.findChild<SettingWindow *>();
            check(window.isVisible() && bool(editor)==(startup==UpdateInstaller::ResumeOption)
                && window.findChild<UpdateChecker *>()->versionInfo().updateState==VersionInfo::UpdateState::Disabled,
                "only an explicitly resumed update starts the selected connection and no restart rechecks immediately");
            if (editor) editor->reject();
            if (startup==UpdateInstaller::FailedOption) {
                const auto reason=app.arguments().value(2);
                const auto fragment=reason==UpdateInstaller::ReleaseUnavailable ? "confirm the release on GitHub"
                    : reason==UpdateInstaller::VerificationFailed ? "verify the downloaded installer"
                    : reason==UpdateInstaller::AuthorizationFailed ? "could not get system authorization"
                    : reason==UpdateInstaller::AuthorizationCancelled ? "authorization was cancelled" : "could not be installed";
                UiWait::until(__FILE__,__LINE__,[]{return QApplication::activeModalWidget()!=nullptr;});
                auto *dialog=qobject_cast<PromptDialog *>(QApplication::activeModalWidget());
                check(dialog && dialog->text().contains(fragment) && dialog->text().contains(QApplication::applicationVersion())
                    && dialog->dismissButton()->isDefault() && dialog->primaryButton()->text()=="Check for updates",
                    "restart explains the update failure and requires an explicit retry");
                if (const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");!report.isEmpty() && reason==UpdateInstaller::ReleaseUnavailable)
                    check(dialog->grab().save(QDir(report).filePath("update-retry.png")),"capture update recovery");
                if (reason==UpdateInstaller::ReleaseUnavailable) {
                    dialog->primaryButton()->click();
                    auto *reply=window.findChild<UpdateChecker *>()->findChild<QNetworkReply *>();
                    check(reply,"retry makes a fresh release check");
                    reply->abort();
                } else {
                    dialog->dismissButton()->click();
                    check(!window.findChild<UpdateChecker *>()->findChild<QNetworkReply *>(),"Later keeps the release check idle");
                }
            }
            check(profile.value("Common/ConnectAfterStart").toBool() && store.checkUpdatesAtStartup() && store.silentStartEnabled(),
                "update restarts do not modify future startup preferences");
        }
        check(QDir(configRoot).removeRecursively(),"clean the isolated update startup profile");
        return 0;
    }
    {
        SavedConnectionStore manager;
        QSettings settings(manager.connectionPath(""),QSettings::IniFormat);
        const bool native = app.arguments().contains("--native-home");
        if (app.arguments().contains("--chinese-startup")) check(manager.setApplicationPreferences("zh_CN",true),"prepare persisted Chinese preference");
        if (app.arguments().contains("--invalid-language")) {
            QSettings state(QDir(configRoot).filePath("state.ini"),QSettings::IniFormat);state.setValue("Global/Language","unsupported");state.sync();
        }
        QLocale::setDefault(QLocale(QLocale::Chinese,QLocale::China));
        QString menuProfile;
        if (native) {
            DefaultSettings::reset(settings);
            settings.setValue("JustConnect/ProfileKind", "Custom");
            settings.setValue(DefaultSettings::RememberAuthentication, false);
            settings.sync();
            menuProfile=manager.createConnection("menu-fixture");
            check(!menuProfile.isEmpty(),"create an isolated profile for menu switching");
        }
        if (app.arguments().size()==1) recoveryStatus(logger,log);
        // Layout and preferences are isolated from real system watchers.
        MainWindow window(&logger,&log,nullptr,[](CoreEngine *,NetworkPolicySession *) -> NetworkAccess * { return nullptr; });
        check(window.isVisible(),"normal startup must show the main window");
        check(window.findChild<UpdateChecker *>()->versionInfo().updateState==VersionInfo::UpdateState::Disabled,
            "turning off startup checks leaves the updater idle");
        settings.sync();
        check(settings.value("JustConnect/ServerAddress")=="vpn.fudan.edu.cn"
            && settings.value("JustConnect/AuthType")=="httpsOauth2",
            "startup persists the ready-to-use Fudan connection");
        const auto options = SavedConnectionService::load(settings);
        check(options.tls.verify && options.tls.allowUnverifiedNodes && options.behavior.rememberAuthentication != native,
            "Fudan starts with tunnel verification skipped and preserves any saved authentication opt-out");
        check(window.focusWidget()==window.centralWidget(),"startup leaves focus on the home surface");
        if (native || app.arguments().size()==1) accessPath(window,logger,log);
        if (app.arguments().size()==1) {
            localProxyDetails(window,true);
            localProxyDetails(window,false);
            window.findChild<ConnectionSession *>()->selectProfile(options.routingMode);
            check(window.findChild<QAction *>("inspectNetworkAction")->isEnabled(),
                "returning to the automatic profile restores network protection");
        }
        if (app.arguments().contains("--auth-language")) authenticationLanguageChangesPreserveData(window);
        if (app.arguments().contains("--profile-language")) {
            controllerLanguageChangesPreserveData(window);
            profileSetupLanguageChangesPreserveData(window);
        }
        if (app.arguments().contains("--chinese-startup")) {
            check(ApplicationLanguage::instance().current()=="zh_CN" && window.findChild<QPushButton *>("connectButton")->text()==QString::fromUtf8("连接"),"a new process restores the saved Chinese preference");
            changeLanguageFromSettings(window,"en");
        }
        if (app.arguments().contains("--invalid-language")) {
            check(ApplicationLanguage::instance().current()=="en" && manager.language()=="unsupported","invalid preferences fall back to English without overwriting evidence");
            window.findChild<QAction *>("preferencesAction")->trigger();
            auto *invalid=window.findChild<QDialog *>("applicationSettingsDialog");
            bool explained=false;for (auto *label:invalid->findChildren<QLabel *>()) explained|=label->text().contains("saved language is invalid");
            check(explained,"invalid language fallback is visible in settings");invalid->reject();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
        }
        if (native) {
#ifdef Q_OS_MACOS
            waitForBlendedNativeFrame(window,true);
            auto *profile = window.findChild<QWidget *>("profileMenuButton");
            const auto headerGap = profile->mapTo(&window,QPoint{}).y()-window.contentsRect().top();
            check(headerGap >= 0 && headerGap < 16,"the macOS profile selector sits closer to the native controls");
            nativeDialogChrome(window);
#endif
            aboutDialog(window);
            nativeHome(window, logger);
            languagePreferences(window);
            updateNotices(window);
            profileMenusKeepTheirActions(window,menuProfile);
        }
        check(window.findChild<QLabel *>("statusTitleLabel")->text()!="Connected","disconnected cannot claim campus readiness");
        window.showMinimized();QCoreApplication::processEvents();
        check(window.isVisible(),"minimization must not hide the only window");
        window.showMaximized();window.showMinimized();
        window.findChild<QAction *>("trayShowAction")->trigger();QCoreApplication::processEvents();
        check(window.isVisible() && !window.isMinimized() && window.isMaximized(),"tray restoration preserves the user's maximized state");
        window.showNormal();
        QDialog prompt(&window);
        prompt.open();
        prompt.showMinimized();
        window.restoreWindow();
        check(QApplication::activeModalWidget()==&prompt && prompt.isVisible() && !prompt.isMinimized(),
            "reopening brings back the pending prompt without dismissing it");
        prompt.reject();
        const bool tray=QSystemTrayIcon::isSystemTrayAvailable();
        if (tray) {
            window.close();QCoreApplication::processEvents();
            check(window.isHidden(),"default close hides the window when a system tray is available");
        }
        window.show();
#ifdef Q_OS_MACOS
        if (native) waitForBlendedNativeFrame(window,true);
#endif
        auto *inspectNetwork = window.findChild<QAction *>("inspectNetworkAction");
        check(inspectNetwork, "network inspection is reachable from the main menu");
        inspectNetwork->trigger();
        QPointer<NetworkPolicyWindow> inspection = window.findChild<NetworkPolicyWindow *>();
        check(inspection && inspection->isVisible(), "network inspection opens without an active connection");
        inspectNetwork->trigger();
        check(window.findChildren<NetworkPolicyWindow *>().size() == 1, "reopening network inspection reuses its window");
        inspection->close();
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        check(!inspection, "closed network inspection releases its window");
        QTcpServer stalledGateway;
        auto *connection=window.findChild<ConnectionSession *>();
        const bool activePreferences=app.arguments().contains("--active-preferences");
        if (activePreferences) {
            check(stalledGateway.listen(QHostAddress::LocalHost),"isolated active preference gateway");
            ConnectionOptions profile;profile.endpoint.server="127.0.0.1";profile.endpoint.port=stalledGateway.serverPort();
            check(connection && connection->start(profile,{}),"start a cancellable real core operation before editing preferences");
            auto *core=connection->findChild<CoreEngine *>();
            check(core,"session owns its core event source");
            const auto observedAt=QDateTime::currentDateTimeUtc();
            int progressUpdates=0;
            const auto progress=QObject::connect(connection,&ConnectionSession::progressChanged,
                &window,[&]{++progressUpdates;});
            emit core->observation("renewal","succeeded",observedAt);
            emit core->observation("traffic","unavailable",observedAt);
            QObject::disconnect(progress);
            check(progressUpdates==0,"maintenance observations do not redraw connection progress");
            window.findChild<QPushButton *>("detailsButton")->click();
            auto *overview=window.findChild<QTreeWidget *>("diagnosticReport");
            const auto renewal=overview->findItems("Session renewal", Qt::MatchExactly);
            const auto traffic=overview->findItems("Traffic keepalive (campus DNS)",Qt::MatchExactly);
            const auto time=observedAt.toLocalTime().toString(Qt::ISODate);
            const auto trayDetail=window.findChild<QSystemTrayIcon *>()->toolTip();
            const auto log=copyConnectionLog(window.findChild<ConnectionDetailsDialog *>());
            check(renewal.size()==1 && renewal.first()->text(1)=="Succeeded · "+time
                && traffic.size()==1 && traffic.first()->text(1).contains("Unavailable · "+time)
                && traffic.first()->text(1).contains("authorized")
                && trayDetail.contains("Last Session renewal: "+renewal.first()->text(1))
                && trayDetail.contains("Last Traffic keepalive (campus DNS): "+traffic.first()->text(1))
                && log.contains("Session renewal: "+renewal.first()->text(1))
                && log.contains("Traffic keepalive (campus DNS): "+traffic.first()->text(1)),
                "overview, tray and copied log distinguish renewal from unavailable traffic probing with its time");
            window.findChild<ConnectionDetailsDialog *>()->reject();
        }
        auto *preferencesAction=window.findChild<QAction *>("preferencesAction");
        check(preferencesAction,"application preferences must be discoverable without a preset configuration");
        const auto openPreferences=[&] {
            preferencesAction->trigger();
            auto *dialog=window.findChild<QDialog *>("applicationSettingsDialog");
            check(dialog && dialog->isVisible(),"application preferences open independently of preset settings");
            return dialog;
        };
        auto *preferences=openPreferences();
        if (activePreferences) {
            check(!preferences->findChild<QLineEdit *>("usernameLineEdit")
                && preferences->findChild<QComboBox *>("languageComboBox")->isEnabled(),"application settings remain independent and editable during a connection");
            window.findChild<QAction *>("settingAction")->trigger();
            auto *editor=window.findChild<SettingWindow *>();
            check(editor && editor!=preferences && !editor->findChild<QLineEdit *>("usernameLineEdit")->isEnabled()
                && editor->findChild<QLabel *>("profileReadOnlyHint")->isVisible(),
                "the separate active connection editor remains read-only");
            editor->reject();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
        }
        if (app.arguments().contains("--preferences-failure")) {
            check(SavedConnectionStore().setCloseToTray(true),"prepare previous global preference");
            const auto state=QDir(configRoot).filePath("state.ini");
            QFile input(state);check(input.open(QIODevice::ReadOnly),"read original preference");const auto original=input.readAll();input.close();
            check(QFile::remove(state) && QDir().mkdir(state),"inject isolated preference storage failure");
            preferences->findChild<QComboBox *>("languageComboBox")->setCurrentIndex(1);
            preferences->findChild<QComboBox *>("closeBehaviorComboBox")->setCurrentIndex(1);
            check(ApplicationLanguage::instance().current()=="en" && preferences->isVisible()
                && preferences->findChild<QComboBox *>("closeBehaviorComboBox")->currentIndex()==0
                && preferences->findChild<QComboBox *>("languageComboBox")->currentIndex()==0
                && !preferences->findChild<QLabel *>("preferenceError")->isHidden(),
                "failed immediate preference saves restore both controls and show the error");
            check(QDir().rmdir(state),"remove isolated failure fixture");
            QFile restore(state);check(restore.open(QIODevice::WriteOnly) && restore.write(original)==original.size(),"restore original preference fixture");restore.close();
            check(SavedConnectionStore().closeToTray(),"failed save cannot replace the previous preference");
        } else {
            preferences->findChild<QComboBox *>("closeBehaviorComboBox")->setCurrentIndex(1);
            check(window.isVisible() && !SavedConnectionStore().closeToTray(),"general preferences persist immediately without closing or disconnecting");
            if (!app.arguments().contains("--close-exits")) check(SavedConnectionStore().setCloseToTray(true),"restore default preference for explicit exit tests");
        }
        preferences->reject();
        QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
        if (activePreferences) {
            const auto state=connection->state();
            const auto source=manager.connectionPath("");QFile profileFile(source);check(profileFile.open(QIODevice::ReadOnly),"read active public profile");
            const auto unchanged=profileFile.readAll();profileFile.close();
            changeLanguageFromSettings(window,"zh_CN");
            check(connection->isActive() && connection->state()==state && window.findChild<QPushButton *>("connectButton")->text()==QString::fromUtf8("取消"),"language changes preserve an active pending connection and its cancel action");
            changeLanguageFromSettings(window,"en");
            check(profileFile.open(QIODevice::ReadOnly) && profileFile.readAll()==unchanged,"global language changes do not rewrite the preset profile");profileFile.close();
            check(connection->isActive() && connection->state()==ConnectionState::Starting,"preference saves must not stop or restart the active session");
            connection->stop();
        }
        bool quitIntercepted=false;
        QElapsedTimer idleQuit;
        TerminationRequests termination;
        QObject::connect(&app, &QGuiApplication::commitDataRequest, &window, &MainWindow::endSystemSession);
        QObject::connect(&termination,&TerminationRequests::requested,&window,[&] {
            check(QThread::currentThread()==app.thread(),"termination request must reach the GUI thread");
            quitIntercepted=true;window.gracefullyQuit();
        });
        QTimer::singleShot(0,&app,[&] {
            if (app.arguments().contains("--close-exits")) {quitIntercepted=true;window.close();return;}
            if (app.arguments().contains("--close-without-tray")) {
                check(!tray && manager.closeToTray(),"exercise the default close preference without a system tray");
                auto *access=window.findChild<CredentialAccess *>();
                emit access->temporarySignInStored();
                emit access->temporarySignInStored();
                const auto prompts=window.findChildren<PromptDialog *>();
                check(prompts.size()==1 && prompts.first()->isVisible() && !prompts.first()->isModal()
                    && prompts.first()->text().contains("Secret Service keyring"),"temporary saves show one nonblocking notice per launch");
                prompts.first()->close();
                quitIntercepted=true;window.close();return;
            }
            if (app.arguments().contains("--wait-for-signal")) {
                QFile output;check(output.open(stdout,QIODevice::WriteOnly),"signal child output");
                output.write("READY\n");output.flush();return;
            }
            if (app.arguments().contains("--system-session")) {
                quitIntercepted=true;
                window.endSystemSession();
                QElapsedTimer repeatedCommit;
                repeatedCommit.start();
                window.endSystemSession();
                check(repeatedCommit.elapsed() < 1000,
                    "a system session callback after cleanup must not wait for a second completion");
                return;
            }
            if (app.arguments().contains("--termination")) {std::raise(SIGTERM);return;}
#ifdef Q_OS_UNIX
            if (app.arguments().contains("--interrupt")) {std::raise(SIGINT);return;}
            if (app.arguments().contains("--hangup")) {std::raise(SIGHUP);return;}
#endif
            if (native) {
                check(!connection->isActive(), "idle menu quit must be measured without an active connection");
                idleQuit.start();
                auto *exitAction = window.findChild<QAction *>("exitAction");
                check(exitAction->menuRole() == QAction::QuitRole && exitAction->shortcut().matches(QKeySequence::Quit)
                    == QKeySequence::ExactMatch, "the native menu and Quit shortcut share the exit action");
                exitAction->trigger();
                quitIntercepted = true;
                return;
            }
            QEvent quit(QEvent::Quit);
            quitIntercepted = QCoreApplication::sendEvent(&app, &quit);
            check(!quit.isAccepted(), "the original platform quit request is deferred until ordered cleanup");
        });
        QTimer::singleShot(10000,&app,[&]{check(false,"ordered quit did not complete");});
        check(app.exec()==0 && quitIntercepted,"application quit must enter the shared asynchronous shutdown");
        if (native) check(idleQuit.isValid() && idleQuit.elapsed() < 1500,
            "idle menu exit reaches application shutdown promptly");
    }
    check(QDir(configRoot).removeRecursively(),"isolated window-test settings cleanup");
}
