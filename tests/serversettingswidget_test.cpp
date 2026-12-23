#include "application/savedconnectionservice.h"
#include "presentation/appearance/applicationappearance.h"
#include "presentation/widgets/serversettingswidget.h"
#include "application/defaultsettings.h"
#include "application/clashextension.h"
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QPlainTextEdit>
#include <QLabel>
#include <QFile>
#include <QJsonDocument>
#include <QFormLayout>
#include <QVBoxLayout>
#include <QLineEdit>
#include <QSettings>
#include <QSpinBox>
#include <QTemporaryDir>
#include <QProcess>
#include <QStandardPaths>
#include <cstdlib>
#include <iostream>
static void check(bool ok,const char *message) { if (!ok) { std::cerr<<message<<'\n'; std::exit(1); } }
static void writeFile(const QString &name, const QByteArray &content)
{
    QFile file(name);
    check(file.open(QIODevice::WriteOnly) && file.write(content)==content.size() && file.flush(),"write the fixture script");
}

static bool checkClashScripts(const QString &standalone,const QString &imported)
{
    const auto node=QStandardPaths::findExecutable("node");
    if (node.isEmpty()) {
        std::cout << "Node unavailable, skipping JavaScript execution" << std::endl;
        return true;
    }
    const auto checks=standalone.toUtf8()+R"JS(
const assert = require('node:assert/strict');
{
  const fs = require('node:fs');
  const vm = require('node:vm');
  const script = fs.readFileSync(process.argv[2], 'utf8');
  const code = `{
    ${script};
    JSON.stringify(main({proxies: []}, 'Current profile') || '')
  }`;
  const result = JSON.parse(vm.runInNewContext(code));
  assert.equal(result.name, 'Current profile');
  assert.equal(result.calls, 1);
  assert.equal(result.originalValue, 'keep');
  assert.deepEqual(result.proxies, [{name:'Fudan', type:'socks5', server:'127.0.0.1', port:32084, udp:true}]);
  assert.ok(result.rules[0].endsWith(',Fudan'));
  assert.equal(result.rules.at(-1), 'MATCH,DIRECT');
}
const original = {name:"复旦大学", type:"http", server:"example.net", port:80};
const groups = [{name:"复旦大学 2", type:"select", proxies:["DIRECT"]}];
const rules = ["DOMAIN-SUFFIX,example.edu,DIRECT", "MATCH,DIRECT"];
const dns = {enable:true};
const config = main({proxies:[original], "proxy-groups":groups, rules, dns});
assert.deepEqual(config.proxies,[original,{name:"复旦大学 3",type:"socks5",server:"127.0.0.1",port:32081,udp:true}]);
const exported = config.rules.slice(0, -rules.length);
assert.equal(exported.length, 5);
assert.ok(exported.every(rule => rule.endsWith(",复旦大学 3")));
assert.ok(exported.some(rule => rule.includes("(NETWORK,TCP),(DST-PORT,443-444)") &&
  rule.includes("(DOMAIN-SUFFIX,campus.example.edu),(NOT,((DOMAIN,campus.example.edu)))")));
assert.ok(exported.some(rule => rule.includes("(NETWORK,TCP),(DST-PORT,8443),(DOMAIN,alias.example.edu)")));
assert.ok(exported.some(rule => rule.includes("(DOMAIN,library.example.edu)")));
assert.ok(!exported.some(rule => rule.includes("(DOMAIN-SUFFIX,library.example.edu)")));
for (const cidr of ["192.0.2.18/31","192.0.2.20/32"]) {
  assert.ok(exported.some(rule => rule.includes("(NETWORK,UDP),(DST-PORT,53),(IP-CIDR," + cidr + ",no-resolve)")));
}
assert.deepEqual(config.rules.slice(-rules.length), rules);
assert.equal(config["proxy-groups"],groups);
assert.equal(config.dns,dns);
const once = JSON.stringify(config);
assert.equal(JSON.stringify(main(config)),once);
function existingScript(config) {
  config.rules = ["DOMAIN,keep.example,DIRECT", "MATCH,DIRECT"];
  addJustConnect(config);
  return config;
}
assert.deepEqual(existingScript({}).rules.slice(-2), ["DOMAIN,keep.example,DIRECT", "MATCH,DIRECT"]);
)JS";
    const auto file=imported+".cjs";
    writeFile(file,checks);
    QProcess js;
    js.setStandardInputFile(QProcess::nullDevice());
    js.setProcessChannelMode(QProcess::MergedChannels);
    js.start(node,{file,imported});
    if (!js.waitForStarted(5000)) {
        std::cerr << "Cannot start Node: " << js.errorString().toStdString() << '\n';
        return false;
    }
    if (!js.waitForFinished(20000)) {
        std::cerr << "Waiting for Node: " << js.errorString().toStdString() << '\n' << js.readAll().toStdString();
        return false;
    }
    if (js.exitStatus()!=QProcess::NormalExit || js.exitCode()!=0) {
        std::cerr << "Node exited with code " << js.exitCode() << '\n' << js.readAll().toStdString();
        return false;
    }
    std::cout << "Both Clash checks passed" << std::endl;
    return true;
}

int main(int argc,char **argv) {
    QApplication app(argc,argv);
    ApplicationAppearance::install();
    check(!app.styleSheet().isEmpty(),"load the real shared input styles");
    QTemporaryDir directory;
    check(directory.isValid(),"isolated server settings");
    const auto path=directory.filePath("profile.ini");
    QSettings settings(path,QSettings::IniFormat);
    settings.setValue("JustConnect/ServerAddress","custom.example.edu");
    settings.setValue("JustConnect/ServerPort",8443); settings.sync();
    QWidget server;
    auto *sections=new QVBoxLayout(&server);
    auto *endpointForm=new QFormLayout;
    endpointForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    sections->addLayout(endpointForm);
    ServerSettingsWidget editor(endpointForm,&server);
    sections->addWidget(&editor);
    editor.load(settings);
    auto *address=server.findChild<QLineEdit *>("serverAddressLineEdit");
    auto *port=server.findChild<QSpinBox *>("serverPortSpinBox");
    auto *verify=editor.findChild<QCheckBox *>("tlsVerifyCheckBox");
    auto *ca=editor.findChild<QPlainTextEdit *>("tlsCaPemEdit");
    auto *rules=editor.findChild<QPlainTextEdit *>("domainDnsRulesEdit");
    auto *dnsHelp=editor.findChild<QLabel *>("domainDnsHelp");
    auto *warning=editor.findChild<QLabel *>("tlsWarningLabel");
    auto *allowNodes=editor.findChild<QCheckBox *>("allowUnverifiedNodesCheckBox");
    auto *nodeWarning=editor.findChild<QLabel *>("nodeTlsWarningLabel");
    check(editor.networkValues().value("JustConnect/TLSVerify").toBool() && warning->isHidden(),"legacy server settings enable certificate verification");
    check(!allowNodes->isChecked() && nodeWarning->isHidden(),"node verification remains enabled by default");
    server.resize(540,680);server.show();app.processEvents();
    auto *mode=editor.findChild<QComboBox *>("routingModeComboBox");
    auto *localPort=editor.findChild<QSpinBox *>("localSocksPortSpinBox");
    auto *httpPort=editor.findChild<QSpinBox *>("localHttpPortSpinBox");
    auto *extraRoutes=editor.findChild<QPlainTextEdit *>("clashTargetsEdit");
    for(auto *field:QList<QWidget *>{address,port,mode}) {
        QLabel *label=nullptr;
        for (auto *candidate:server.findChildren<QLabel *>())
            if (candidate->buddy()==field) label=candidate;
        if (label && std::abs(label->geometry().center().y()-field->geometry().center().y())>1)
            qWarning() << field->objectName() << label->geometry() << field->geometry();
        check(label && label->buddy()==field && std::abs(label->geometry().center().y()-field->geometry().center().y())<=1,
            "server address and port labels are centered beside their styled fields");
    }
    check(address->geometry().bottom()<port->y() && address->x()==port->x()
        && address->width()==port->width(),"address and port occupy separate full-width rows");
    check(mode->currentIndex()==0 && mode->mapTo(&server,QPoint()).y()>port->geometry().bottom() && mode->y()<verify->y()
        && localPort->isHidden() && httpPort->isHidden() && extraRoutes->isHidden(),"mode is near the top and only local mode shows proxy fields");
    auto *routingWarning=editor.findChild<QLabel *>("routingModeWarningLabel");
    check(routingWarning, "the routing notice exists");
#if defined(Q_OS_LINUX)
    check(routingWarning->isVisibleTo(&editor) && !routingWarning->text().isEmpty(),
        "automatic routing explains its authorization or the missing host setup");
    if (routingWarning->text().contains("not installed as a root-owned"))
        check(routingWarning->text().contains("root-owned executable")
            && routingWarning->text().contains("setup-network-helper"),
            "a missing helper names its protected location and the system installer");
#else
    check(routingWarning->isHidden(), "the Linux setup notice is hidden on other platforms");
#endif
    auto *routingHelp=editor.findChild<QLabel *>("routingModeHelp");
    check(routingHelp && routingHelp->isVisible() && routingHelp->text().contains("authorization"),
        "automatic routing explains its system scope");
    check(dnsHelp && routingHelp->font().pointSizeF()==dnsHelp->font().pointSizeF()
        && routingHelp->palette().windowText()==dnsHelp->palette().windowText(),
        "routing and per-domain DNS hints use the same text size and color");
    mode->setCurrentIndex(1);
    check(routingWarning->isHidden(),"local proxy mode hides the automatic routing notice");
    localPort->setValue(32081);
    httpPort->setValue(0);
    check(routingHelp->text().contains("SSH") && routingHelp->text().contains("unchanged")
        && localPort->specialValueText()=="Required","manual setup explains app configuration and the mandatory SOCKS port");
    mode->setCurrentIndex(0);
    const auto automatic=SavedConnectionService::load(editor.networkValues());
    check(automatic.proxy.httpBind=="127.0.0.1:0" && automatic.proxy.socksBind=="127.0.0.1:0",
        "automatic browser coexistence gets independent loopback ports even with local HTTP disabled");
    mode->setCurrentIndex(1);
    check(SavedConnectionService::load(editor.networkValues()).proxy.httpBind.isEmpty() && localPort->value()==32081,
        "returning to local mode preserves disabled HTTP and the user's SOCKS port");
    httpPort->setValue(32082);
    extraRoutes->setPlainText("192.0.2.18:22");
    auto local=SavedConnectionService::load(editor.networkValues());
    check(local.routingMode==RoutingMode::LocalProxy && local.proxy.socksBind=="127.0.0.1:32081"
        && local.proxy.httpBind=="127.0.0.1:32082",
        "local settings preserve the configured SOCKS and HTTP ports");
    check(!localPort->isHidden() && !httpPort->isHidden() && !extraRoutes->isHidden() && extraRoutes->maximumHeight()==ca->maximumHeight()
        && local.proxy.additionalClashTargets=="192.0.2.18:22","local settings expose and save extra routes with the same field style");
    check(rules->isVisibleTo(&editor) && !dnsHelp->text().contains("Clash"),
        "domain DNS remains independently editable");
    app.processEvents();
    const auto snapshot=QJsonDocument::fromJson(R"JSON({
      "listeners":{"socks":"127.0.0.1:32081"},
      "domain_resources":{".campus.example.edu":[{"protocol":"tcp","port_min":443,"port_max":444}],
                          "library.example.edu":[{"protocol":"tcp","port_min":1,"port_max":65535}]},
      "domain_dns_permissions":{"alias.example.edu":[{"protocol":"tcp","port_min":8443,"port_max":8443}]},
      "ip_resources":[{"ip_min":"192.0.2.18","ip_max":"192.0.2.20","protocol":"udp","port_min":53,"port_max":53},
                      {"ip_min":"192.0.2.21","ip_max":"192.0.2.21","protocol":"icmp","port_min":1,"port_max":65535}]
    })JSON").object();
    const auto script=ClashExtension::prepare(local,"复旦大学",snapshot).script();
    check(ClashExtension::prepare(local,"Fudan",{}).script().isEmpty() && !script.isEmpty(),"export requires a live resource snapshot");
    const auto initialExport=ClashExtension::prepare(local,"Fudan",snapshot);
    check(initialExport.script().contains("\"name\":\"Fudan\""),"export uses the current connection name");

    auto authentication=local;
    authentication.endpoint.server="alias.example.edu";
    auto gated=snapshot;
    gated["proxy_export_status"]=QJsonObject{{"alias.example.edu","included"},{"192.0.2.18:22","unauthorized"}};
    const auto filtered=ClashExtension::prepare(authentication,"Campus",gated);
    check(filtered.destinations["alias.example.edu"]=="excluded" && filtered.skipped==2
        && !filtered.script().contains("(DST-PORT,8443)") && !filtered.script().contains("192.0.2.18:22"),
        "the script excludes sign-in names and never embeds individual export outcomes");

    const auto globalScript = directory.filePath("Script.js");
    const auto read = [](const QString &name) {
        QFile file(name);
        check(file.open(QIODevice::ReadOnly),"read the fixture script");
        return file.readAll();
    };
    const QByteArray original = "\xef\xbb\xbf// Existing global script\r\n"
        "var calls = 0; var addJustConnect = 'keep';\r\n"
        "const main = (config, profileName) => ({...config, name: profileName, calls: ++globalThis.calls,\r\n"
        "  originalValue: addJustConnect, rules: ['MATCH,DIRECT']}); // no final newline";
    writeFile(globalScript,original);
    using ImportResult = ClashExtension::ImportResult;
    check(!ClashExtension::hasIntegration(globalScript) && ClashExtension::removeScript(globalScript)==ImportResult::Conflict
        && read(globalScript)==original,"an unmanaged user script cannot be removed");
    check(ClashExtension::importScript(globalScript,ClashExtension::prepare({},"Fudan",snapshot))==ImportResult::Unavailable && read(globalScript)==original,
        "import does not change the file with no local-proxy session");
    check(ClashExtension::importScript(globalScript,initialExport)==ImportResult::Saved,"import the current campus rules");
    const auto firstImport = read(globalScript);
    check(ClashExtension::hasIntegration(globalScript) && firstImport.startsWith(original.first(3)) && firstImport.contains(original.sliced(3))
        && read(globalScript+".justconnect.bak")==original,"preserve the existing script bytes and original backup");
    check(ClashExtension::importScript(globalScript,initialExport)==ImportResult::Saved && read(globalScript)==firstImport,
        "importing the same connection twice leaves identical script bytes");
    auto changedSnapshot = snapshot;
    changedSnapshot["listeners"] = QJsonObject{{"socks", "127.0.0.1:32084"}};
    auto dnsPermissions = snapshot["domain_dns_permissions"].toObject();
    dnsPermissions["late.example.edu"] = dnsPermissions["alias.example.edu"];
    changedSnapshot["domain_dns_permissions"] = dnsPermissions;
    const auto refreshed=ClashExtension::prepare(local,"Fudan",changedSnapshot);
    check(ClashExtension::importScript(globalScript,refreshed)==ImportResult::Saved,"refresh the imported SOCKS port and DNS grants");
    const auto updatedImport = read(globalScript);
    check(updatedImport.contains("32084") && !updatedImport.contains("32081") && read(globalScript+".justconnect.bak")==original,
        "refresh replaces only the managed rules and retains the original backup");
    const auto lateRule = "(NETWORK,TCP),(DST-PORT,8443),(DOMAIN,late.example.edu)";
    check(updatedImport.contains(lateRule) && refreshed.script().contains(lateRule),
        "a newly resolved DNS grant reaches both copy and import with the same limits");

    check(checkClashScripts(script,globalScript),"evaluate imported and standalone Clash rules");
    const auto editedOutside = updatedImport + "\n// new user content outside the managed script\n";
    writeFile(globalScript,editedOutside);
    check(ClashExtension::importScript(globalScript,initialExport)==ImportResult::Conflict
        && read(globalScript)==editedOutside && read(globalScript+".justconnect.bak")==original,
        "refuse a changed managed layout without deleting external edits");
    auto editedGenerated=updatedImport;
    editedGenerated.replace("const baseName = node.name;", "const baseName = 'user-edited';");
    writeFile(globalScript,editedGenerated);
    check(ClashExtension::importScript(globalScript,initialExport)==ImportResult::Conflict
        && ClashExtension::removeScript(globalScript)==ImportResult::Conflict && read(globalScript)==editedGenerated,
        "both update and removal preserve external edits inside generated code");

    auto legacy=firstImport;
    const auto checksum=legacy.indexOf("// JustConnect generated SHA-256 ");
    check(checksum>=0,"managed sections have an integrity check");
    legacy.remove(checksum,legacy.indexOf('\n',checksum)+1-checksum);
    auto editedLegacy=legacy;
    editedLegacy.replace("const originalRules", "let originalRules");
    writeFile(globalScript,editedLegacy);
    check(ClashExtension::removeScript(globalScript)==ImportResult::Conflict && read(globalScript)==editedLegacy,
        "legacy script edits are never stripped by marker position alone");
    writeFile(globalScript,legacy);
    check(ClashExtension::importScript(globalScript,initialExport)==ImportResult::Saved
        && read(globalScript)==firstImport && read(globalScript+".justconnect.legacy.bak")==legacy,
        "v0.1.0 scripts migrate only after reproducing the generated section and keeping the old bytes");

    auto custom=original;
    custom.replace("['MATCH,DIRECT']","['DOMAIN,custom.campus.test,DIRECT', 'MATCH,DIRECT']");
    auto editedOriginal=updatedImport;
    editedOriginal.replace(original.sliced(3),custom.sliced(3));
    writeFile(globalScript,editedOriginal);
    check(ClashExtension::importScript(globalScript,initialExport)==ImportResult::Saved
        && read(globalScript).contains(custom.sliced(3)) && read(globalScript+".justconnect.bak")==original,
        "refresh retains in-place user rule edits and never replaces the original backup");
    check(ClashExtension::removeScript(globalScript)==ImportResult::Saved && read(globalScript)==custom
        && !ClashExtension::hasIntegration(globalScript) && read(globalScript+".justconnect.bak")==original,
        "removal restores the edited user script including BOM, line endings and no final newline");
    check(ClashExtension::importScript(globalScript,initialExport)==ImportResult::Saved
        && read(globalScript+".justconnect.bak")==original && ClashExtension::removeScript(globalScript)==ImportResult::Saved
        && read(globalScript)==custom,"import after removal preserves both the first backup and the later custom script");
    mode->setCurrentIndex(0);
    check(rules->isVisibleTo(&editor) && !dnsHelp->text().contains("Clash"),
        "automatic routing keeps domain DNS editable without Clash guidance");
    allowNodes->setChecked(true);
    const auto nodePolicy=SavedConnectionService::load(editor.networkValues());
    check(nodePolicy.tls.verify && nodePolicy.tls.allowUnverifiedNodes && !nodeWarning->isHidden() && warning->isHidden(),"node exception is explicit and leaves authentication verification enabled");
    verify->setChecked(false); ca->setPlainText("explicit private CA");
    check(!warning->isHidden(),"explicit unsafe choice shows an identity-protection warning");
    int endpointChanges = 0;
    QObject::connect(&editor, &ServerSettingsWidget::serverChanged, &editor, [&] { ++endpointChanges; });
    address->setText("draft.example.edu");
    port->setValue(9443);
    rules->setPlainText("service.custom.example 192.0.2.53");
    check(endpointChanges == 2 && editor.serverAddress() == "draft.example.edu" && editor.serverPort() == 9443,
        "custom endpoint changes notify and preserve the edited values");
    QSettings unchanged(path,QSettings::IniFormat);
    check(unchanged.value("JustConnect/ServerAddress")=="custom.example.edu" && unchanged.value("JustConnect/ServerPort")==8443,"editing and cancelling do not save");
    auto values=editor.endpointValues();
    values.insert(editor.networkValues());
    if (!SavedConnectionService::writePublic(settings,values)) return 1;
    QSettings saved(path,QSettings::IniFormat);
    editor.load(saved);
    check(SavedConnectionService::load(saved).dns.domainDnsRules=="service.custom.example 192.0.2.53","custom DNS rules survive save and reload");
    check(allowNodes->isChecked() && !nodeWarning->isHidden(),"explicit node policy and warning survive save and reload");
    check(!editor.networkValues().value("JustConnect/TLSVerify").toBool() && editor.networkValues().value("JustConnect/TLSCAPEM").toString()=="explicit private CA" && !warning->isHidden(),"explicit TLS policy survives save and reload");
    app.processEvents();
    auto *caLabel=editor.findChild<QLabel *>("serverCaLabel");
    check(caLabel && caLabel->buddy()==ca && caLabel->x()==ca->x() && ca->x()==rules->x()
        && ca->width()==rules->width() && ca->maximumHeight()==rules->maximumHeight(),
        "the CA and DNS editors use aligned labels and matching field sizes");
    check(ca->isVisibleTo(&editor) && ca->toPlainText()=="explicit private CA",
        "the CA editor is visible and preserves the stored certificate");
    check(saved.value("JustConnect/ServerAddress")=="draft.example.edu" && saved.value("JustConnect/ConnectionKind")=="Custom","explicit apply saves selected endpoint");
    settings.setValue("Common/NeedsConfiguration",true);
    editor.load(settings);
    check(!address->isReadOnly() && !port->isReadOnly() && editor.serverAddress() == "draft.example.edu",
        "an older server remains editable for explicit confirmation");
    settings.setValue("Common/NeedsConfiguration",false);
    settings.setValue("JustConnect/ConnectionKind","Fudan");
    editor.load(settings);
    check(!editor.isBuiltIn() && editor.serverAddress()=="draft.example.edu","inconsistent saved preset never overwrites a valid custom endpoint");
    DefaultSettings::applyBuiltInConnection(settings);
    editor.load(settings);
    check(editor.isBuiltIn() && address->isReadOnly() && port->isReadOnly()
        && editor.serverAddress() == "vpn.fudan.edu.cn"
        && rules->toPlainText() == "zb.fudan.edu.cn\ncloud.fudan.edu.cn\nelearning.fudan.edu.cn",
        "Fudan displays its fixed endpoint and domain DNS default");
    settings.remove("JustConnect/TLSVerify");
    editor.load(settings);
    check(verify->isChecked() && allowNodes->isChecked() && SavedConnectionService::load(settings).tls.allowUnverifiedNodes,
        "Fudan skips tunnel verification by default while verifying the sign-in server");
    settings.setValue("JustConnect/AllowUnverifiedNodes",false);
    DefaultSettings::initialize(settings);
    editor.load(settings);
    check(!allowNodes->isChecked() && !SavedConnectionService::load(settings).tls.allowUnverifiedNodes,
        "initialization preserves a saved choice to verify the tunnel");
    settings.setValue(DefaultSettings::DomainDnsRules,"");
    editor.load(settings);
    check(ca->isVisibleTo(&editor) && !ca->placeholderText().isEmpty(),
        "the CA editor stays visible with its existing PEM hint");
    check(rules->toPlainText().isEmpty() && SavedConnectionService::load(settings).dns.domainDnsRules.isEmpty(),
        "an explicitly removed preset rule stays removed");
    std::cout<<"PASS: fixed Fudan endpoint, independent custom draft and explicit apply\n";
}
