#include <QApplication>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <cstdlib>
#include <QFileDialog>
#include <QLabel>
#include <QFormLayout>
#include <QGroupBox>
#include <QLineEdit>
#include <QMenu>
#include <QPlainTextEdit>
#include <QKeyEvent>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QStandardPaths>
#include <QUuid>
#include <QScopeGuard>
#include <QSpinBox>
#include <QStyleOptionComboBox>
#include <QScrollArea>
#include <QScrollBar>
#include "presentation/widgets/applicationpreferenceswidget.h"
#include "tests/uiwait.h"
#include "presentation/i18n/applicationlanguage.h"
#include <QTemporaryDir>
#include <QTimer>
#include <QComboBox>
#include <QSemaphore>
#include <atomic>
#include "application/savedconnectionservice.h"
#include "presentation/appearance/applicationappearance.h"
#include "infrastructure/autostart/autostart.h"
#include "presentation/presentationhelpers.h"
#include "tests/credentialstorefixture.h"
#include <iostream>
#include "presentation/dialogs/settingwindow/settingwindow.h"
#include "infrastructure/settings/savedconnectionstore.h"
#include "infrastructure/storage/applicationpaths.h"
#include "application/defaultsettings.h"
using PresentationHelpers::PromptDialog;

static void check(bool ok,const char *message) { if (!ok) { std::cerr<<message<<'\n'; std::exit(1); } }
static int checkFormRows(QWidget *view) {
    int checked=0;
    for(auto *form:view->findChildren<QFormLayout *>()) {
        for(int row=0;row<form->rowCount();++row) {
            auto *labelItem=form->itemAt(row,QFormLayout::LabelRole),*fieldItem=form->itemAt(row,QFormLayout::FieldRole);
            auto *label=labelItem?labelItem->widget():nullptr,*field=fieldItem?fieldItem->widget():nullptr;
            if (fieldItem && fieldItem->layout() && fieldItem->layout()->count()>0)
                field=fieldItem->layout()->itemAt(0)->widget();
            if(!label || !field || !label->isVisible() || !field->isVisible() || label->geometry().right()>=field->x()) continue;
            const auto offset=label->geometry().center().y()-field->geometry().center().y();
            if (std::abs(offset)>1) std::cerr<<label->objectName().toStdString()<<" offset: "<<offset<<'\n';
            check(std::abs(offset)<=1,
                "visible form labels are vertically centered beside their fields");
            ++checked;
        }
    }
    return checked;
}
static void write(const QString &path,const QByteArray &data) { check(QDir().mkpath(QFileInfo(path).absolutePath()),"create fixture directory"); QFile f(path); check(f.open(QIODevice::WriteOnly) && f.write(data)==data.size(),"write fixture"); }
static QByteArray read(const QString &path) { QFile f(path); check(f.open(QIODevice::ReadOnly),"read fixture"); return f.readAll(); }
#define waitForSettings(...) UiWait::until(__FILE__, __LINE__, __VA_ARGS__, 6000)

static void exerciseSettings(QApplication &app,const QTemporaryDir &directory) {
    ApplicationAppearance::install();
    app.setApplicationName("JustConnect settings test-"+QUuid::createUuid().toString(QUuid::Id128));
    app.setOrganizationName("JustConnect-test");
    const auto configRoot=QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    const auto dataRoot=QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    const auto cleanup=qScopeGuard([&] { QDir(configRoot).removeRecursively(); QDir(dataRoot).removeRecursively(); });
    QSettings settings(directory.filePath("profile.ini"),QSettings::IniFormat); DefaultSettings::reset(settings);
    settings.setValue("Credential/Username","fixture-user");
    settings.setValue("Credential/Password",QString::fromLatin1(QByteArray("fixture-password").toBase64()));
    settings.setValue("JustConnect/ServerAddress","vpn.example.invalid");
    settings.setValue("JustConnect/ServerPort",65535);
    settings.setValue("JustConnect/AuthID","persisted-id"); settings.setValue("JustConnect/AuthSubType","password");
    settings.setValue(DefaultSettings::SignInMethodName,"Campus password");
    settings.setValue("Credential/OtherAccount/Ticket","retained-ticket");
    settings.setValue("OtherApplication/Value","retained-value"); settings.sync();
    settings.setValue("JustConnect/SOCKS5Port",0);settings.setValue("JustConnect/HTTPPort",19443);
    settings.setValue("JustConnect/DNSTTL",61);settings.setValue("JustConnect/KeepAliveMode","target");
    settings.setValue("JustConnect/KeepAliveURL","https://campus.example.invalid/status");settings.sync();
    auto backend=std::make_unique<MemoryCredentialStore>();auto *store=backend.get();CredentialAccess access(std::move(backend));
    auto ready=[&] {waitForSettings([&]{return !access.isBusy(settings.fileName());});app.processEvents();};
    const auto capture=[](QWidget *view,const QString &name) {
        const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
        if (!report.isEmpty()) check(view->grab().save(QDir(report).filePath(name+".png")),"capture the settings action");
    };
    QTimer unexpectedMessage;
    QObject::connect(&unexpectedMessage,&QTimer::timeout,[&] {
        for (auto *widget:QApplication::topLevelWidgets()) if(auto *box=qobject_cast<PromptDialog *>(widget);box && box->isVisible()) {
            std::cerr<<"Unexpected initial settings message: "<<box->text().toStdString()<<'\n';std::exit(1);
        }
    });unexpectedMessage.start(10);
    // Saving an unrelated change must preserve the selected opaque identity.
    { auto *initial=new SettingWindow(nullptr,&access,CredentialAccess::source(settings,ApplicationPaths::clientDataFile("fixture"))); initial->show();ready();
      initial->resize(640,480); app.processEvents();
      check(checkFormRows(initial)>=3,"check real connection, sign-in and account rows");
      check(initial->height()<=480,"settings fit a short screen without forcing the dialog beyond its bounds");
      check(!initial->findChild<QComboBox *>("languageComboBox") && initial->findChild<QLineEdit *>("serverAddressLineEdit"),
          "connection settings contain connection fields without global preferences");
      initial->findChild<QCheckBox *>("tlsVerifyCheckBox")->setChecked(false);
      initial->findChild<QCheckBox *>("allowUnverifiedNodesCheckBox")->setChecked(true);
      app.processEvents();
      auto *scroll=initial->findChild<QScrollArea *>("loginTab");
      check(scroll && scroll->verticalScrollBar()->maximum()>0 && initial->height()<=480,"long settings and TLS warnings scroll within the dialog");
      auto *port=initial->findChild<QSpinBox *>("serverPortSpinBox");
      auto *method=initial->findChild<QComboBox *>("authTypeComboBox");
      auto *load=initial->findChild<QPushButton *>("loadAuthQueryButton");
      check(method->mapTo(scroll->viewport(),QPoint()).y()>port->mapTo(scroll->viewport(),QPoint(0,port->height())).y()
          && scroll->viewport()->rect().contains(load->mapTo(scroll->viewport(),load->rect().bottomRight())),
          "method discovery is visible immediately below the server endpoint even on a short screen");
      auto *address=initial->findChild<QLineEdit *>("serverAddressLineEdit");
      address->setFocus();
      QKeyEvent next(QEvent::KeyPress,Qt::Key_Tab,Qt::NoModifier);
      QApplication::sendEvent(address,&next);app.processEvents();
      check(QApplication::focusWidget()==port,"Tab follows the endpoint from address to port");
      QApplication::sendEvent(port,&next);app.processEvents();
      check(QApplication::focusWidget()==method,"Tab from the server port goes to the sign-in method");
      QApplication::sendEvent(method,&next);app.processEvents();
      check(QApplication::focusWidget()==load,"Tab reaches method discovery without visiting unrelated settings");
      auto *username=initial->findChild<QLineEdit *>("usernameLineEdit"); username->setFocus();
      QKeyEvent tab(QEvent::KeyPress,Qt::Key_Tab,Qt::NoModifier); QApplication::sendEvent(username,&tab);app.processEvents();
      auto *password=initial->findChild<QLineEdit *>("passwordLineEdit");
      check(QApplication::focusWidget()==password && scroll->viewport()->rect().contains(password->mapTo(scroll->viewport(),QPoint(0,0))),"keyboard focus brings lower settings into view");
      auto *authenticator=initial->findChild<QLineEdit *>("totpSecretLineEdit");
      check(authenticator->isVisible() && authenticator->y()>password->geometry().bottom()
          && authenticator->x()==password->x(),"the authenticator key occupies its own aligned row after the password");
      auto *footer=initial->findChild<QDialogButtonBox *>("buttonBox");
      check(footer->buttons().size()==2,"connection settings have exactly one save action and one cancel action");
      check(initial->rect().contains(footer->geometry()),"apply and cancel remain visible outside the scrolling settings");
      for (const auto *name:{"importPushButton","exportPushButton","resetDefaultPushButton"}) {
          auto *action=initial->findChild<QPushButton *>(name);
          check(action && action->isVisible() && !action->text().isEmpty() && !action->icon().isNull()
              && !action->isFlat() && !scroll->isAncestorOf(action)
              && initial->rect().contains(QRect(action->mapTo(initial,QPoint()),action->size())),
              "labeled profile actions stay visible in the fixed footer");
      }
      auto *reset=initial->findChild<QPushButton *>("resetDefaultPushButton");
      initial->resize(760,480);app.processEvents();
      const int wideViewport=scroll->viewport()->height();
      for (auto *button : footer->buttons())
          check(button->height()==reset->height() && button->width()>=button->sizeHint().width(),
              "save and cancel match the file actions in height and fit their captions");
      check(reset->mapTo(initial,reset->rect().bottomRight()).y()<footer->y()
          && initial->rect().contains(footer->geometry()),
          "file operations stay separate from the save row in a wide window");
      initial->resize(460,480);app.processEvents();
      const auto *digits=port->findChild<QLineEdit *>();
      check(scroll->horizontalScrollBar()->maximum()==0 && address->width()>=address->sizeHint().width()
          && address->geometry().bottom()<port->y() && address->x()==port->x() && port->value()==65535
          && digits->rect().marginsRemoved(digits->textMargins()).width()>=digits->fontMetrics().horizontalAdvance(port->text())+4,
          "a narrow editor keeps the address and all five port digits usable without horizontal scrolling");
      QStyleOptionComboBox option;option.initFrom(method);
      const auto content=method->style()->subControlRect(QStyle::CC_ComboBox,&option,QStyle::SC_ComboBoxEditField,method);
      check(content.width()>=method->fontMetrics().horizontalAdvance(method->currentText())
          && method->toolTip()==method->currentText(),"the narrow picker fits the saved method and exposes its full name");
      scroll->verticalScrollBar()->setValue(0);
      capture(initial,"endpoint-compact");
      check(reset->mapTo(initial,reset->rect().bottomRight()).y()<footer->y()
          && initial->rect().contains(footer->geometry()) && scroll->viewport()->height()==wideViewport,
          "narrow windows keep the same viewport height and both rows of actions visible");
      initial->resize(640,480);app.processEvents();
      check(method->currentText()=="Campus password" && method->count()==1 && load->isVisibleTo(initial)
          && load->height()==method->height() && !load->icon().isNull() && !load->text().isEmpty()
          && !initial->findChild<QPushButton *>("cancelAuthQueryButton")->isVisibleTo(initial),
          "the saved sign-in name and discovery action share one aligned row in the idle editor");
      check(initial->findChild<QGroupBox *>("serverGroup")->font().pointSizeF()>method->font().pointSizeF(),
          "section headings have a larger type size than form controls");
      auto *remember=initial->findChild<QCheckBox *>("rememberAuthenticationCheckBox");
      check(remember && remember->isChecked(),"remember authentication is checked by default");
      initial->findChild<QCheckBox *>("tlsVerifyCheckBox")->setChecked(false);
      check(!initial->findChild<QSpinBox *>("socks5PortSpinBox") && !initial->findChild<QComboBox *>("keepAliveModeComboBox"),
          "technical proxy and traffic-probe controls are absent from everyday settings");
      auto *keyLabel=initial->findChild<QLabel *>("credentialsFormLabel2");
      keyLabel->setStyleSheet("font-size: 17px;");
      app.processEvents();
      check(keyLabel->geometry().right()<authenticator->x()
          && std::abs(keyLabel->geometry().center().y()-authenticator->geometry().center().y())<=1,
          "a taller font keeps the authenticator label aligned with the input on short screens");
      initial->prepareToConnect();
      initial->resize(760,480);app.processEvents();
      initial->resize(initial->width()-footer->width()+footer->minimumSizeHint().width()-1,480);
      app.processEvents();
      check(reset->mapTo(initial,reset->rect().bottomRight()).y()<footer->y(),
          "the save group wraps before the gap between groups can squeeze Save and connect");
      int intents=0;
      QObject::connect(initial,&SettingWindow::connectRequested,[&]{++intents;});
      initial->findChild<QPushButton *>("saveProfileButton")->click(); ready();
      check(intents==1,"implicit setup resumes the requested connection once after a successful save");
      check(settings.value("JustConnect/AuthID")=="persisted-id" && settings.value("JustConnect/AuthSubType")=="password"
          && settings.value(DefaultSettings::SignInMethodName)=="Campus password",
          "the selected authentication identity and displayed name survive settings reload/apply");
      const auto reloaded=SavedConnectionService::load(settings);
      check(reloaded.routingMode==RoutingMode::Automatic && !reloaded.tls.verify && settings.value(DefaultSettings::SocksPortKey).toInt()==0
          && settings.value(DefaultSettings::HTTPPortKey).toInt()==19443 && reloaded.dns.ttl==61 && reloaded.behavior.rememberAuthentication
          && reloaded.keepAlive.mode=="target" && reloaded.keepAlive.url=="https://campus.example.invalid/status",
          "validated settings draft and reloaded connection share TLS, disabled listener, port and DNS values"); }
    unexpectedMessage.stop();
    const auto cache=ApplicationPaths::clientDataFile("fixture"),otherCache=ApplicationPaths::clientDataFile("other");
    check(!QFileInfo::exists(cache) && !QFileInfo::exists(otherCache),"locating legacy cache creates no plaintext files");
    write(cache,"current authentication"); write(otherCache,"other authentication");
    QString expectedText,fileSelection; bool shown=false;
    bool reviewingImport=false;
    bool confirmAction=false;
    QTimer dismiss;
    QObject::connect(&dismiss,&QTimer::timeout,[&] {
        for (auto *widget:QApplication::topLevelWidgets()) {
            if (auto *message=qobject_cast<PromptDialog *>(widget); message && message->isVisible()) {
                if (reviewingImport) {
                    capture(message,"import-preview");
                    check(message->primaryButton()->text()=="Import into draft" && message->text().contains("Unsaved edits")
                        && message->text().contains("server") && message->text().contains("account") && message->text().contains("routing and DNS")
                        && message->text().contains("ignored · 2") && message->text().contains("skips tunnel verification")
                        && !message->text().contains("imported-user") && !message->text().contains("ignored-secret"),
                        "review names the changed groups, trust exception and skipped count without copying private fields");
                } else {
                    if (message->text()!=expectedText) std::cerr<<"Unexpected prompt: "<<message->text().toStdString()<<'\n';
                    check(!expectedText.isEmpty() && message->text()==expectedText,"only the expected operation message is shown");
                }
                shown=true;
                auto *primary=message->primaryButton();
                auto *cancel=message->dismissButton();
                if (cancel) check(primary->property("promptPrimary").toBool() && !cancel->property("promptPrimary").toBool()
                    && cancel->isDefault() && !primary->isDefault(),"settings confirmations highlight the action and default to cancel");
                if (!cancel || confirmAction) primary->click();
                else {
                    QKeyEvent enter(QEvent::KeyPress,Qt::Key_Return,Qt::NoModifier);
                    QApplication::sendEvent(message,&enter);
                }
            } else if (auto *dialog=qobject_cast<QFileDialog *>(widget); dialog && dialog->isVisible() && !fileSelection.isEmpty()) {
                const auto path=fileSelection; fileSelection.clear();
                // QFileDialog::selectFile leaves a focused name field untouched.
                auto *fileName=dialog->findChild<QLineEdit *>("fileNameEdit");
                check(fileName,"Qt file dialog has a name field");
                dialog->setDirectory(QFileInfo(path).absolutePath());
                fileName->setFocus();
                fileName->setText(QFileInfo(path).fileName());
                check(QMetaObject::invokeMethod(dialog,"accept") && !dialog->isVisible(),"accept selected test file");
            }
        }
    }); dismiss.start(1);
    auto open=[&] { auto *window=new SettingWindow(nullptr,&access,CredentialAccess::source(settings,ApplicationPaths::clientDataFile("fixture"))); window->show();ready(); return window; };
    const auto edit=[&](QSettings &profile) {
        auto *editor=new SettingWindow(nullptr,&access,CredentialAccess::source(profile,{}));
        editor->show();waitForSettings([&]{return !access.isBusy(profile.fileName());});app.processEvents();
        return editor;
    };
    {
        QSettings legacy(directory.filePath("legacy-server.ini"),QSettings::IniFormat);
        DefaultSettings::reset(legacy);DefaultSettings::applyBuiltInConnection(legacy);
        legacy.setValue("JustConnect/ConnectionKind","Custom");
        const QString original="ZB.fudan.edu.cn.\t192.0.2.53\ncustom.example.edu\n";
        legacy.setValue(DefaultSettings::DomainDnsRules,original);
        auto *editor=edit(legacy);
        auto *rules=editor->findChild<QPlainTextEdit *>("domainDnsRulesEdit");
        auto *button=editor->findChild<QPushButton *>("presetDomainsButton");
        auto *menu=button->menu();
        check(button->isVisibleTo(editor),"an older connection can compare the preset for its endpoint");
        auto *area=editor->findChild<QScrollArea *>("loginTab");
        area->verticalScrollBar()->setValue(button->mapTo(area->widget(),QPoint()).y());
        app.processEvents();
        capture(editor,"domain-dns");
        menu->popup(button->mapToGlobal(button->rect().bottomLeft()));app.processEvents();
        const auto entries=menu->actions();
        check(entries.size()==3 && entries.first()->isChecked() && !entries.first()->isEnabled()
            && entries[1]->isEnabled() && entries[1]->text()=="cloud.fudan.edu.cn","an explicit DNS server counts as an existing rule");
        capture(menu,"domain-dns-menu");
        menu->setActiveAction(entries[1]);
        QKeyEvent select(QEvent::KeyPress,Qt::Key_Return,Qt::NoModifier);
        QApplication::sendEvent(menu,&select);
        check(rules->toPlainText()==original+"cloud.fudan.edu.cn" && legacy.value(DefaultSettings::DomainDnsRules)==original,
            "one missing name is appended to the draft without replacing the custom DNS or adding the other preset");
        rules->undo();
        check(rules->toPlainText()==original,"a preset addition is one undo step");
        rules->redo();
        auto *port=editor->findChild<QSpinBox *>("serverPortSpinBox");
        port->setValue(8443);check(button->isHidden(),"different service port hides presets");
        port->setValue(443);check(button->isVisibleTo(editor),"restoring the preset endpoint restores the comparison");
        editor->findChild<QLineEdit *>("serverAddressLineEdit")->setText("vpn.example.edu");
        check(button->isHidden(),"unrelated hosts do not offer the preset");
        editor->reject();
        check(legacy.value(DefaultSettings::DomainDnsRules)==original,"cancelling preserves intentional omissions");
    }
    {
        QSettings linked(directory.filePath("linked.ini"),QSettings::IniFormat);
        DefaultSettings::reset(linked);
        linked.setValue("JustConnect/ServerAddress","vpn.first.invalid");
        linked.setValue("JustConnect/AuthType","cas");
        linked.setValue("Credential/Username","example-user");
        auto *editor=edit(linked);
        auto *account=editor->findChild<QLabel *>("linkedAccountLabel");
        check(account->isVisibleTo(editor) && account->text().contains(QStringLiteral("ex•••er"))
            && editor->findChild<QLineEdit *>("usernameLineEdit")->text().isEmpty(),
            "a linked web account is masked and stays out of the password editor");
        capture(editor,"account-linked");
        editor->findChild<QCheckBox *>("rememberAuthenticationCheckBox")->setChecked(false);
        editor->findChild<QPushButton *>("saveProfileButton")->click();
        waitForSettings([&]{return !access.isBusy(linked.fileName());});
        check(linked.value("Credential/Username")=="example-user","disabling reuse preserves the account binding");
        editor=edit(linked);
        editor->findChild<QLineEdit *>("serverAddressLineEdit")->setText("vpn.second.invalid");
        auto *method=editor->findChild<QComboBox *>("authTypeComboBox");
        method->setCurrentIndex(method->findData("cas"));
        check(editor->findChild<QLabel *>("linkedAccountLabel")->isHidden(),"a different gateway cannot display the previous account");
        editor->findChild<QPushButton *>("saveProfileButton")->click();
        waitForSettings([&]{return !access.isBusy(linked.fileName());});
        check(linked.value("JustConnect/ServerAddress")=="vpn.second.invalid" && linked.value("Credential/Username").toString().isEmpty(),
            "a hidden web account does not follow a change of gateway");
    }
    settings.setValue("JustConnect/KeepAliveURL","ssh://campus.example.invalid:22");settings.sync();
    QPointer<SettingWindow> window=open();
    expectedText="The traffic probe setting is invalid. Reset the probe to automatic and clear its target? Changes apply only after saving.";shown=false;
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(shown && window && settings.value("JustConnect/KeepAliveURL")=="ssh://campus.example.invalid:22",
        "hidden advanced settings still pass core validation before any save");
    auto *rules=window->findChild<QPlainTextEdit *>("domainDnsRulesEdit");
    rules->setPlainText("\n \nfirst.test\nother.test 192.0.2.53\nFIRST.test.");
    confirmAction=true;shown=false;
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(shown && window && settings.value("JustConnect/KeepAliveURL")=="ssh://campus.example.invalid:22",
        "cancel leaves the error in place and a later reset only changes the draft");
    expectedText="Check line 5 in Per-domain DNS. Use a unique host name and an optional campus IPv4 DNS address.";
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(window && rules->textCursor().selectedText()=="FIRST.test." && rules->textCursor().blockNumber()==4
        && rules->toPlainText().contains("other.test 192.0.2.53"),"a duplicate names the actual editor line after leading whitespace");
    rules->clear();
    window->findChild<QComboBox *>("routingModeComboBox")->setCurrentIndex(1);
    window->findChild<QSpinBox *>("localSocksPortSpinBox")->setValue(19442);
    window->resize(600,480);
    app.processEvents();
    auto *scroll=window->findChild<QScrollArea *>("loginTab");
    for (auto reason : {ConnectionError::LOCAL_PROXY_LISTEN,ConnectionError::LOCAL_HTTP_LISTEN}) {
        scroll->verticalScrollBar()->setValue(0);
        window->prepareToConnect(reason);
        app.processEvents();
        for (auto *button : window->findChild<QDialogButtonBox *>("buttonBox")->buttons())
            check(button->width()>=button->sizeHint().width(),"the full action labels fit when repairing a port conflict");
        auto *field=window->findChild<QSpinBox *>(reason==ConnectionError::LOCAL_HTTP_LISTEN ? "localHttpPortSpinBox" : "localSocksPortSpinBox");
        capture(window,reason==ConnectionError::LOCAL_PROXY_LISTEN ? "repair-socks" : "repair-http");
        check(window->focusWidget()==field && field->findChild<QLineEdit *>()->hasSelectedText()
            && scroll->viewport()->rect().contains(QRect(field->mapTo(scroll->viewport(),QPoint()),field->size())),
            "Edit ports reveals and selects the failed listener on a short screen");
    }
    window->findChild<QSpinBox *>("localSocksPortSpinBox")->setValue(19443);
    expectedText="Choose different ports for SOCKS5 and HTTP, or turn off HTTP.";shown=false;
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(shown && window && window->focusWidget()==window->findChild<QSpinBox *>("localHttpPortSpinBox"),
        "a port conflict puts the keyboard back on the optional HTTP field");
    window->findChild<QSpinBox *>("localHttpPortSpinBox")->setValue(0);
    auto *targets=window->findChild<QPlainTextEdit *>("clashTargetsEdit");
    targets->setPlainText("192.0.2.1:443\ninvalid\n192.0.2.2:22");
    expectedText="Check line 2 in Additional Clash destinations. Enter one IPv4 address and TCP port per line.";
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(window && targets->textCursor().selectedText()=="invalid","focus the malformed destination without modifying valid lines");
    window->reject();ready();confirmAction=false;
    check(settings.value("JustConnect/KeepAliveURL")=="ssh://campus.example.invalid:22" && settings.value(DefaultSettings::SocksPortKey).toInt()==0,
        "abandoning a repair does not change saved settings");
    settings.setValue("JustConnect/KeepAliveURL","https://campus.example.invalid/status");
    settings.setValue("JustConnect/KeepAliveMode","off");settings.sync();
    window=open();expectedText.clear();window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(settings.value("JustConnect/KeepAliveMode")=="off" && settings.value("JustConnect/KeepAliveURL")=="https://campus.example.invalid/status",
        "simplifying the editor preserves a disabled traffic mode and its saved target");
    window=open();
    const auto savedController=QStringLiteral("http://127.0.0.1:31002");
    check(SavedConnectionStore().setControllerAddress(savedController),"seed the saved controller choice");
    ApplicationPreferencesWidget preferences(nullptr);
    preferences.resize(preferences.sizeHint().expandedTo(QSize(540,560)));preferences.show();app.processEvents();
    check(checkFormRows(&preferences)==2,"check both global preference dropdown rows");
    const auto *language=preferences.findChild<QComboBox *>("languageComboBox");
    const auto *behavior=preferences.findChild<QComboBox *>("closeBehaviorComboBox");
    const int wide=preferences.width();
    preferences.resize(behavior->geometry().right(),preferences.height());
    check(language->x()==behavior->x() && checkFormRows(&preferences)==0
        && behavior->parentWidget()->contentsRect().contains(behavior->geometry()),
        "both preference rows wrap in the same resize when the longer field misses by one pixel");
    preferences.resize(wide,preferences.height());
    check(checkFormRows(&preferences)==2,"both preference rows return to the same column immediately");
    const auto *chooser=preferences.findChild<QPushButton *>("controllerSettingsButton");
    for (auto *label:preferences.findChildren<QLabel *>())
        check(!label->text().contains(savedController),"settings do not expose the controller address on the overview");
    check(chooser->toolTip()=="Saved address" && chooser->accessibleDescription()==chooser->toolTip()
        && SavedConnectionStore().setControllerAddress({}),"the chooser describes the saved mode without showing its address");
    preferences.hide();
    const auto statePath=QDir(QFileInfo(SavedConnectionStore().connectionPath("")).absolutePath()).filePath("state.ini");
    auto *updates=preferences.findChild<QCheckBox *>("checkUpdateAfterStartCheckBox");
    check(updates && updates->isChecked() && !window->findChild<QCheckBox *>("checkUpdateAfterStartCheckBox"),
        "startup update checks default to on and live only in app settings");
    updates->setChecked(false);
    check(!SavedConnectionStore().checkUpdatesAtStartup(),"opting out of startup update checks saves immediately");
    const auto retainedTTL=settings.value("JustConnect/DNSTTL");
    check(SavedConnectionStore().setSilentStartEnabled(false),"seed an existing global preference before injecting its write failure");
    check(QFile::rename(statePath,statePath+".backup") && QDir().mkdir(statePath),"simulate global preference write failure");
    updates->setChecked(true);
    check(!updates->isChecked() && !preferences.findChild<QLabel *>("preferenceError")->isHidden(),
        "an unsuccessful update preference save restores the last displayed choice");
    preferences.findChild<QCheckBox *>("silentStartCheckBox")->setChecked(true);
    check(window && window->isVisible() && settings.value("JustConnect/DNSTTL")==retainedTTL
        && !preferences.findChild<QCheckBox *>("silentStartCheckBox")->isChecked()
        && !preferences.findChild<QLabel *>("preferenceError")->isHidden(),
        "global preference failure restores its control and leaves the profile unchanged");
    check(QDir().rmdir(statePath) && QFile::rename(statePath+".backup",statePath),"repair global preference storage");
    check(!SavedConnectionStore().silentStartEnabled() && !SavedConnectionStore().checkUpdatesAtStartup(),
        "failed preference writes preserve the previous choices");
    expectedText.clear();window->reject();ready();
    settings.setValue("JustConnect/SecondaryDNS","not-an-address");
    settings.setValue("JustConnect/LocalDNSServer","not a resolver");settings.sync();window=open();
    expectedText="The backup DNS address is invalid. Clear only this address? Changes apply only after saving.";shown=false;
    window->findChild<QPushButton *>("saveProfileButton")->click();
    check(shown && window->isVisible() && settings.value("JustConnect/SecondaryDNS")=="not-an-address" && !QFileInfo::exists(cache) && store->values.value(ConnectionCredentialVault::legacyCacheKey(settings.value(ConnectionCredentialVault::ScopeSetting).toString()))=="current authentication","core validation rejects bad DNS before persistence or cache changes");
    confirmAction=true;
    window->findChild<QPlainTextEdit *>("domainDnsRulesEdit")->setPlainText("keep.example.invalid");
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(window && settings.value("JustConnect/SecondaryDNS")=="not-an-address","resetting the backup DNS still requires explicit save");
    expectedText="The local DNS address is invalid. Clear only this address? Changes apply only after saving.";shown=false;
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(shown && window && settings.value("JustConnect/LocalDNSServer")=="not a resolver","another invalid DNS setting gets its own confirmation");
    confirmAction=false;expectedText.clear();
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(settings.value("JustConnect/SecondaryDNS").toString().isEmpty() && settings.value("JustConnect/LocalDNSServer").toString().isEmpty()
        && settings.value(DefaultSettings::DomainDnsRules)=="keep.example.invalid"
        && settings.value("JustConnect/KeepAliveURL")=="https://campus.example.invalid/status" && settings.value("JustConnect/DNSTTL")==61,
        "repair preserves valid hidden settings and independent draft changes");
    window=open();
    window->findChild<QLineEdit *>("serverAddressLineEdit")->setText("changed.example.invalid");
    auto *method=window->findChild<QComboBox *>("authTypeComboBox");method->setCurrentIndex(method->findData("psw"));
    const auto startup=AutoStart::setEnabled(true);
    check(!startup.succeeded() && !startup.mayHaveChanged,"invalid test startup identity is rejected before mutation");
    auto *autoStart = preferences.findChild<QCheckBox *>("autoStartCheckBox");
    autoStart->setChecked(true);
    check(preferences.isSavingStartup() && !autoStart->isEnabled(),
        "autostart keeps its control busy while the system command runs outside the UI");
    UiWait::until(__FILE__, __LINE__, [&] { return !preferences.isSavingStartup(); });
    check(window->isVisible() && !SavedConnectionStore().autoStartEnabled()
        && autoStart->isEnabled() && !autoStart->isChecked()
        && preferences.findChild<QLabel *>("preferenceError")->text()==PresentationHelpers::platformOperationMessage(startup),
        "autostart failure is inline, restores the choice, and keeps the connection draft");
    const auto startupMessage=preferences.findChild<QLabel *>("preferenceError")->text();
    check(!startup.detail.isEmpty() && !startupMessage.contains(startup.detail),"raw platform diagnostics do not mix with localized user hints");
    check(ApplicationLanguage::instance().savePreferences("zh_CN",SavedConnectionStore().closeToTray()),"switch language while an operation error is visible");
    app.processEvents();
    check(preferences.findChild<QLabel *>("preferenceError")->text()==PresentationHelpers::platformOperationMessage(startup)
        && preferences.findChild<QLabel *>("preferenceError")->text()!=startupMessage,"visible operation errors retranslate from their stored typed result");
    check(ApplicationLanguage::instance().savePreferences("en",SavedConnectionStore().closeToTray()),"restore English after the inline error language check");
    app.processEvents();
    check(settings.value("JustConnect/ServerAddress")=="vpn.example.invalid" && !QFileInfo::exists(cache)
        && store->values.value(ConnectionCredentialVault::legacyCacheKey(settings.value(ConnectionCredentialVault::ScopeSetting).toString()))=="current authentication",
        "failed startup operation does not mutate profile settings or authentication");
    expectedText.clear();
    window->findChild<QPushButton *>("saveProfileButton")->click(); ready();
    check(settings.value("JustConnect/ServerAddress")=="changed.example.invalid" && !QFileInfo::exists(cache) && read(otherCache)=="other authentication","legacy cache is sealed and other profiles remain unchanged after saving");
    write(cache,"preserved authentication"); settings.setValue("JustConnect/ExtraArguments","obsolete-argument");
    window=open(); window->findChild<QPlainTextEdit *>("domainDnsRulesEdit")->setPlainText("service.example.invalid");
    window->findChild<QPushButton *>("saveProfileButton")->click(); ready();
    check(!settings.contains("JustConnect/ExtraArguments") && settings.value("JustConnect/DNSTTL")==61 && settings.value(DefaultSettings::DomainDnsRules)=="service.example.invalid" && read(cache)=="preserved authentication","obsolete-field cleanup, network edits and refreshed URL previews retain valid authentication");
    window=open();window->prepareToConnect();int cancelledIntents=0;QObject::connect(window,&SettingWindow::connectRequested,[&]{++cancelledIntents;}); expectedText=QCoreApplication::translate("SettingWindow","Reset this draft to its defaults? Changes take effect after saving.");
    confirmAction=false;
    window->findChild<QPushButton *>("resetDefaultPushButton")->click();
    check(window->findChild<QLineEdit *>("serverAddressLineEdit")->text()=="changed.example.invalid",
        "pressing Return in the reset confirmation keeps the draft");
    confirmAction=true;
    window->findChild<QPushButton *>("resetDefaultPushButton")->click(); expectedText.clear(); confirmAction=false;
    check(window->findChild<QLineEdit *>("serverAddressLineEdit")->text().isEmpty()
        && window->findChild<QCheckBox *>("rememberAuthenticationCheckBox")->isChecked(),"reset restores default connection values in the draft");
    window->findChild<QPushButton *>("dismissSettingsButton")->click(); ready();
    check(cancelledIntents==0 && settings.value("JustConnect/ServerAddress")=="changed.example.invalid" && read(cache)=="preserved authentication"
        && SavedConnectionService::load(settings).behavior.rememberAuthentication,"cancelled reset preserves configuration, cache consent and pending legacy archive");
    const auto imported=directory.filePath("import.ini");
    { QSettings source(imported,QSettings::IniFormat); DefaultSettings::reset(source); source.setValue("Credential/Username","imported-user"); source.setValue("JustConnect/ServerAddress","imported.example.invalid");
      source.setValue("JustConnect/AllowUnverifiedNodes",true);source.setValue("JustConnect/SecondaryDNS","invalid-import");
      source.setValue("Credential/Password","ignored-secret");source.setValue("OtherApplication/Value","ignored-secret");
      source.remove("JustConnect/KeepAliveMode");source.setValue("JustConnect/KeepAlive",false);source.setValue("JustConnect/KeepAliveURL","https://imported.example.invalid/status");source.sync(); }
    const auto originalImport=read(imported);
    window=open();
    auto *draftPassword=window->findChild<QLineEdit *>("passwordLineEdit");
    draftPassword->setText("retained-draft");
    reviewingImport=true;shown=false;
    fileSelection=imported; window->findChild<QPushButton *>("importPushButton")->click();
    check(shown && fileSelection.isEmpty() && draftPassword->text()=="retained-draft"
        && window->findChild<QLineEdit *>("usernameLineEdit")->text()=="fixture-user","cancelling import preserves the entire draft");
    confirmAction=true;fileSelection=imported;window->findChild<QPushButton *>("importPushButton")->click();
    reviewingImport=false;confirmAction=false;
    check(fileSelection.isEmpty() && draftPassword->text().isEmpty() && window->findChild<QLineEdit *>("usernameLineEdit")->text()=="imported-user",
        "confirmed import populates only public draft fields");
    expectedText="The backup DNS address is invalid. Clear only this address? Changes apply only after saving.";shown=false;
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(shown && window && settings.value("Credential/Username")=="fixture-user","an imported legacy field must pass validation before a save");
    expectedText.clear();
    window->findChild<QPushButton *>("dismissSettingsButton")->click(); ready();
    check(settings.value("Credential/Username")=="fixture-user" && read(imported)==originalImport && read(cache)=="preserved authentication","cancelled import changes neither source file nor saved profile/cache");
    window=open(); const auto exported=directory.filePath("export.ini");
    window->findChild<QLineEdit *>("serverAddressLineEdit")->setText("unsaved.example.invalid");
    auto *button=window->findChild<QPushButton *>("exportPushButton");
    auto *menu=button->menu();
    check(menu && button->text()=="Export saved","one export control identifies the saved source");
    menu->popup(button->mapToGlobal(button->rect().bottomLeft()));app.processEvents();
    check(menu->actions().size()==2 && menu->actions().first()->text().contains("School template")
        && menu->actions().last()->text().contains("includes account details"),"sharing is first and the personal option describes its scope");
    capture(menu,"export-menu");
    menu->close();
    const auto shared=directory.filePath("school.ini");
    fileSelection=shared;menu->actions().first()->trigger();
    QSettings school(shared,QSettings::IniFormat);
    check(fileSelection.isEmpty() && school.value("JustConnect/ServerAddress")==settings.value("JustConnect/ServerAddress")
        && !school.contains("Credential/Username") && !school.contains(DefaultSettings::DomainDnsRules)
        && window->findChild<QLineEdit *>("serverAddressLineEdit")->text()=="unsaved.example.invalid",
        "school template takes only the saved endpoint and method, leaving edits intact");
    fileSelection=exported;menu->actions().last()->trigger();
    QSettings publicExport(exported,QSettings::IniFormat);
    check(fileSelection.isEmpty() && publicExport.value("JustConnect/ServerAddress")==settings.value("JustConnect/ServerAddress")
        && publicExport.value("Credential/Username")=="fixture-user" && !publicExport.contains("Credential/Password")
        && !publicExport.contains("Credential/TOTPSecret") && !publicExport.contains("Credential/OtherAccount/Ticket")
        && !publicExport.contains("OtherApplication/Value") && !publicExport.contains("JustConnect/LoginURL"),"export saves public configuration without credentials, private unknown fields or session URLs");
    window->reject(); app.processEvents();
    check(settings.value("Credential/OtherAccount/Ticket")=="retained-ticket" && settings.value("OtherApplication/Value")=="retained-value" && read(otherCache)=="other authentication","other accounts and application data survive all operations");
    // A blank field preserves the saved half of the credential pair; deletion is explicit.
    settings.setValue("JustConnect/AuthType","psw");settings.sync();
    const auto source=CredentialAccess::source(settings,cache);auto secured=source.connectionOptions;
    secured.credentials.password="saved-password";secured.credentials.totpSecret="saved-totp";
    ConnectionCredentialVault vault(*store);check(vault.save(source.scope,secured).succeeded(),"fixture secure account");
    auto other=secured;other.credentials.username="other-user";check(vault.save(source.scope,other).succeeded(),"fixture other secure account");
    // The deliberately conflicting old cache is retained, without preventing a public-only edit.
    window=open();window->findChild<QLineEdit *>("passwordLineEdit")->clear();
    window->findChild<QPlainTextEdit *>("domainDnsRulesEdit")->setPlainText("other.example.invalid");
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    ConnectionCredentials loaded;
    check(vault.load(source.scope,secured,loaded).succeeded() && loaded.password=="saved-password"
        && loaded.totpSecret=="saved-totp" && settings.value(DefaultSettings::DomainDnsRules)=="other.example.invalid" && settings.value("JustConnect/DNSTTL")==61,"blank secret fields do not erase secure credentials when an unrelated public field changes");
    QFile::remove(cache);
    window=open();check(window->findChild<QLineEdit *>("passwordLineEdit")->text()=="saved-password","secure credentials populate the real settings window");
    int temporaryNotices=0;
    QObject::connect(&access,&CredentialAccess::temporarySignInStored,[&]{++temporaryNotices;});
    store->sessionOnly=true;
    window->findChild<QLineEdit *>("passwordLineEdit")->clear();window->findChild<QLineEdit *>("totpSecretLineEdit")->setText("replacement-totp");
    window->findChild<QPushButton *>("saveProfileButton")->click();ready();
    check(vault.load(source.scope,secured,loaded).succeeded() && loaded.password=="saved-password" && loaded.totpSecret=="replacement-totp","editing TOTP while leaving password blank preserves the password");
    window=open();
    auto *lifetime=window->findChild<QLabel *>("credentialStatusLabel");
    check(temporaryNotices==1 && lifetime->isVisibleTo(window) && lifetime->text().contains("until you quit"),
        "memory-only save notifies once and the editor shows the lifetime on re-open");
    auto *clear=window->findChild<QPushButton *>("clearCredentialButton");
    waitForSettings([&]{return clear->parentWidget()->rect().contains(clear->geometry());});
    check(clear->width()==clear->sizeHint().width() && !clear->icon().isNull()
        && clear->height()==window->findChild<QPushButton *>("importPushButton")->height(),
        "clearing credentials is a compact labeled action that fits the profile editor");
    capture(window,"temporary-credentials");
    store->sessionOnly=false;
    auto *username=window->findChild<QLineEdit *>("usernameLineEdit");
    auto *draftRules=window->findChild<QPlainTextEdit *>("domainDnsRulesEdit");
    const auto unsavedRules=QStringLiteral("draft.example.invalid 192.0.2.1");
    draftRules->setPlainText(unsavedRules);
    username->setText("other-user");
    check(lifetime->isHidden(),"a new draft does not inherit another account's storage notice");
    check(!clear->isEnabled() && !clear->toolTip().isEmpty(),"a different draft account cannot clear the saved account");
    username->setText("fixture-user");
    check(clear->isEnabled() && draftRules->toPlainText()==unsavedRules,
        "returning to the saved account restores cleanup without replacing unsaved network settings");
    window->findChild<QLineEdit *>("serverAddressLineEdit")->setText("other.example.invalid");
    check(!clear->isEnabled(),"changing the server detaches the saved credentials");
    window->reject();ready();window=open();
    std::cerr<<"Settings: clear one account\n";
    expectedText=QCoreApplication::translate("SettingWindow","Clear saved passwords and authenticator keys for %1? Other accounts are unaffected.").arg("fixture-user");confirmAction=true;
    window->findChild<QPushButton *>("clearCredentialButton")->click();ready();expectedText.clear();confirmAction=false;
    check(vault.load(source.scope,secured,loaded).status==CredentialStatus::NotFound
        && vault.load(source.scope,other,loaded).succeeded() && loaded.password=="saved-password"
        && !settings.contains("Credential/Password") && window->findChild<QLineEdit *>("passwordLineEdit")->text().isEmpty()
        && window->findChild<QLabel *>("credentialStatusLabel")->isVisibleTo(window),"explicit settings deletion clears only the saved account and its displayed secrets, with visible confirmation");
    window->reject();ready();
    // Only the source value survives; neither window borrows the originating QSettings.
    const auto seed=[&](const QString &name,const QString &password) {
        QSettings origin(directory.filePath("late-"+name+".ini"),QSettings::IniFormat);
        DefaultSettings::reset(origin);origin.setValue("JustConnect/ServerAddress","vpn.example.invalid");
        origin.setValue("Credential/Username",name);
        const auto snapshot=CredentialAccess::source(origin,{});
        auto secured=snapshot.connectionOptions;secured.credentials.password=password;secured.credentials.totpSecret="saved-totp";
        check(vault.save(snapshot.scope,secured).succeeded(),"seed isolated late-result account");
        return snapshot;
    };
    std::cerr<<"Settings: discard a stale read and save the other account\n";
    const auto alice=seed("alice","alice-secret"),bob=seed("bob","bob-secret");
    QSemaphore entered,resume;std::atomic_bool gated=false;
    store->beforeRead=[&] {
        if (!gated.exchange(true)) {entered.release();check(resume.tryAcquire(1,6000),"release delayed settings read");}
    };
    QPointer<SettingWindow> old=new SettingWindow(nullptr,&access,alice);old->show();
    check(entered.tryAcquire(1,1000),"old settings credential read started");old->reject();delete old.data();
    QPointer<SettingWindow> current=new SettingWindow(nullptr,&access,bob);current->show();
    auto *password=current->findChild<QLineEdit *>("passwordLineEdit");
    password->setText("manual-draft");
    auto *save=current->findChild<QPushButton *>("saveProfileButton");
    check(save->isEnabled() && save->isDefault(),"Save is available while the credential read is queued");
    bool accepted=false;
    QObject::connect(current.data(),&QDialog::accepted,[&]{accepted=true;});
    save->click();
    check(!save->isEnabled() && !password->isEnabled(),"a queued save freezes the submitted draft");
    resume.release();
    waitForSettings([&]{return accepted && !access.isBusy(alice.path) && !access.isBusy(bob.path);});
    store->beforeRead={};
    check(vault.load(alice.scope,alice.connectionOptions,loaded).succeeded() && loaded.password=="alice-secret"
        && vault.load(bob.scope,bob.connectionOptions,loaded).succeeded() && loaded.password=="manual-draft"
        && loaded.totpSecret=="saved-totp",
        "a queued save applies the password edit to the correct account and preserves its unread TOTP");
    std::cerr<<"Settings: roll back a failed connection and retry\n";
    QSettings newDraft(directory.filePath("new-draft.ini"),QSettings::IniFormat);
    DefaultSettings::reset(newDraft);
    const auto draftSource=CredentialAccess::source(newDraft,{});
    int publicationAttempts=0;
    bool allowPublish=false,draftAccepted=false;
    QPointer<SettingWindow> draft=new SettingWindow(nullptr,&access,draftSource,nullptr,[&] {
        ++publicationAttempts;
        return allowPublish;
    });
    QObject::connect(draft.data(),&QDialog::accepted,[&]{draftAccepted=true;});
    draft->show();
    draft->findChild<QLineEdit *>("serverAddressLineEdit")->setText("draft.example.invalid");
    auto *draftMethod=draft->findChild<QComboBox *>("authTypeComboBox");
    draftMethod->setCurrentIndex(draftMethod->findData("psw"));
    draft->findChild<QLineEdit *>("usernameLineEdit")->setText("draft-account");
    draft->findChild<QLineEdit *>("passwordLineEdit")->setText("draft-secret");
    auto *draftSave=draft->findChild<QPushButton *>("saveProfileButton");
    expectedText=QCoreApplication::translate("SettingWindow","Could not create the connection. Check file permissions and try again.");
    shown=false;
    draftSave->click();
    waitForSettings([&]{return shown && publicationAttempts==1 && !draft->isSaving();});
    newDraft.sync();
    const auto staged=SavedConnectionService::load(newDraft);
    check(draft->isVisible() && !draftAccepted && staged.credentials.username=="draft-account"
        && vault.load(draftSource.scope,staged,loaded).status==CredentialStatus::NotFound
        && !read(newDraft.fileName()).contains("draft-secret")
        && draft->findChild<QLineEdit *>("passwordLineEdit")->text()=="draft-secret",
        "failed publication removes staged secure credentials and keeps the editable draft");
    allowPublish=true;
    expectedText.clear();
    draftSave->click();
    waitForSettings([&]{return draftAccepted && !access.isBusy(draftSource.path);});
    check(publicationAttempts==2 && vault.load(draftSource.scope,staged,loaded).succeeded() && loaded.password=="draft-secret",
        "retry publishes the same draft and preserves its securely stored credential");
    std::cerr<<"Settings: switch sign-in methods\n";
    // Retain the SMS/SSO contracts of the removed wizard in the shared editor.
    for (const auto &method:QStringList{"smsCheckCode","cas","httpsOauth2"}) {
        QSettings account(directory.filePath(method+".ini"),QSettings::IniFormat);DefaultSettings::reset(account);
        account.setValue("JustConnect/ServerAddress","vpn.example.invalid");account.setValue("JustConnect/AuthType",method);
        account.setValue("JustConnect/AuthID","selected-method");account.setValue("JustConnect/LoginDomain","campus");
        account.setValue("JustConnect/PhoneCountryCode","86");account.setValue("JustConnect/PhoneNumber","123456");account.sync();
        auto *editor=new SettingWindow(nullptr,&access,CredentialAccess::source(account,{}));editor->show();
        waitForSettings([&]{return !access.isBusy(account.fileName());});app.processEvents();
        auto *country=editor->findChild<QLineEdit *>("countryCodeLineEdit");auto *phone=editor->findChild<QLineEdit *>("phoneNumberLineEdit");
        check(!editor->findChild<QLineEdit *>("passwordLineEdit")->isVisibleTo(editor)
            && phone->isVisibleTo(editor)==(method=="smsCheckCode"),"the editor exposes only the selected method's credential fields");
        if (method=="smsCheckCode") {country->setText("852");phone->setText("98765432");}
        editor->findChild<QPushButton *>("saveProfileButton")->click();waitForSettings([&]{return !access.isBusy(account.fileName());});app.processEvents();
        check(account.value("JustConnect/AuthType")==method && account.value("JustConnect/AuthID")=="selected-method"
            && SavedConnectionService::load(account).endpoint.phone==(method=="smsCheckCode" ? "852-98765432" : "86-123456"),
            "SMS editing and credential-free SSO saves retain their method identity and hidden phone values");
        QApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    }
    std::cout<<"PASS: real settings validation, failures, verified legacy quarantine, import/reset cancellation and export\n";
}

int main(int argc,char **argv) {
    QTemporaryDir directory; check(directory.isValid(),"isolated settings");
    QStandardPaths::setTestModeEnabled(true);
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc,argv);
    app.setQuitOnLastWindowClosed(false);
    // Asynchronous saves can open a modal confirmation. Run the desktop event loop throughout.
    QTimer::singleShot(0,&app,[&] {
        exerciseSettings(app,directory);
        app.quit();
    });
    return app.exec();
}
