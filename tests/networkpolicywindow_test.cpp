#include "presentation/dialogs/networkpolicywindow.h"
#include "presentation/appearance/applicationappearance.h"
#include "application/networkpolicysession.h"
#include <QAccessible>
#include <QApplication>
#include <QPersistentModelIndex>
#include <QElapsedTimer>
#include <QDir>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QInputDialog>
#include <QPointer>
#include <QPixmap>
#include <QScrollBar>
#include <QThread>
#include <QTranslator>
#include <QDialogButtonBox>
#include <QTreeWidget>
#include <QTabWidget>
#include <QTabBar>
#include <atomic>
#include <iostream>
#include <memory>
#include <stdexcept>

static void check(bool ok, const char *message) { if (!ok) throw std::runtime_error(message); }
template<class Predicate> static void until(Predicate ready)
{
    QElapsedTimer elapsed;
    elapsed.start();
    while (!ready()) {
        check(elapsed.elapsed() < 5000, "Network inspection UI timed out");
        QCoreApplication::processEvents();
        QThread::msleep(1);
    }
}
class Engine : public CoreEngine
{
public:
    int policies = 0;
    QString lanName = "LAN <bridge>&";
    QJsonObject lastPolicy;
    bool start(const ConnectionOptions &, Operation) override { return true; }
    void stop() override { emit finished(ConnectionError::NONE); }
    void respond(const QJsonObject &) override {}
    void updatePolicy(const QJsonObject &policy) override { ++policies; lastPolicy = policy; }
    void readSnapshot(Snapshot kind, const QString &id) override {
        QJsonObject data;
        if (kind == Snapshot::Network) data = {{"schema_version", 1},
            {"network", QJsonObject{
                {"interfaces", QJsonArray{QJsonObject{{"index", qint64(2147483648LL)}, {"name", "OTHER"}, {"addresses", QJsonArray{}}},
                    QJsonObject{{"index", qint64(2147483649LL)}, {"name", lanName}, {"up", true},
                    {"addresses", QJsonArray{"192.168.24.19/24"}}}}},
                {"routes", QJsonArray{QJsonObject{{"destination", "192.168.24.0/24"}, {"interface_index", qint64(2147483649LL)}}}}}}};
        else data = {{"resources", QJsonObject{
            {"ip_resources", QJsonArray{QJsonObject{{"ip_min", "192.168.24.10"}, {"ip_max", "192.168.24.20"},
                {"protocol", "tcp"}, {"port_min", 22}, {"port_max", 22}}}},
            {"dns_records", QJsonObject{{"ssh.campus.test", QJsonArray{"192.168.24.12"}}}},
            {"campus_dns", "192.168.24.53"}, {"campus_dns_enabled", false}}}};
        emit snapshotReady(kind, id, data, RequestStatus::Success);
    }
};

int main(int argc, char **argv) try
{
    QApplication app(argc, argv);
    ApplicationAppearance::install();
    check(!app.styleSheet().isEmpty(),"load the shared network protection styles");
    Engine engine;
    std::atomic_bool fail = false;
    const auto readDns = [&] {
        return fail ? DnsSnapshot{{PlatformOperationResult::Status::TimedOut, {}}, {}}
                    : DnsSnapshot{{}, {
                        {"nrpt", QJsonArray{QJsonObject{{"Namespace", QJsonArray{"host", ".mesh.test", "."}}}}},
                        {"dynamic_store", QJsonObject{
                            {"State:/Network/Service/a/DNS", QJsonObject{{"SupplementalMatchDomains", QJsonArray{""}}}},
                            {"Setup:/Network/Service/a/DNS", QJsonObject{{"SearchDomains", QJsonArray{"saved.test"}}}}}},
                        {"macos_resolvers",QJsonArray{
                            QJsonObject{{"scope","unscoped"},{"resolver",2},{"interface_index",0},{"domain","static.active.test"},{"search",QJsonArray{"active.search"}}},
                            QJsonObject{{"scope","interface"},{"resolver",1},{"interface_index",qint64(2147483649LL)},
                                {"domain","bound.test"},{"search",QJsonArray{}}}}}}};
    };
    NetworkPolicySession session(&engine, readDns);
    NetworkPolicyWindow window(&session);
    window.show();
    auto *tabs = window.findChild<QTabWidget *>();
    const auto capture=[&](const QString &name) {
        const auto report=qEnvironmentVariable("JC_UI_REPORT_DIR");
        if (!report.isEmpty()) {
            QCoreApplication::processEvents();
            const auto label=tabs->tabText(tabs->currentIndex());
            check(!label.isEmpty() && tabs->fontMetrics().inFont(label.front()),
                "network protection previews need a font for the active tab language");
            check(window.grab().save(QDir(report).filePath("policy-"+name+".png")),"save network protection preview");
        }
    };
    auto *tree = window.findChild<QTreeWidget *>("networkPolicyTargets");
    auto *retry = window.findChild<QPushButton *>("retryNetworkPolicy");
    auto *status = window.findChild<QLabel *>("networkPolicyStatus");
    auto *dns = window.findChild<QTreeWidget *>("networkPolicyDnsNamespaces");
    check(tree && retry && status && tree->topLevelItemCount() == 0 && retry->isHidden(), "Inactive model became actionable");
    emit engine.sessionStarted("1");
    check(tree->topLevelItemCount() == 0, "Pending model retained rows");
    emit engine.connectionEstablished();
    until([&] { return session.status() == CoreEngine::RequestStatus::Success; });
    check(tree->topLevelItemCount() == 3 && retry->isHidden(), "Complete original ranges not shown or retry visible on success");
    const auto checkTable = [&](QTreeWidget *table) {
        const auto *header=table->header();
        until([&]{return header->length()>=header->viewport()->width();});
        const int width=header->viewport()->width();
        const int minimumWidth=header->minimumSectionSize()*header->count();
        const int length=header->length();
        if (length>qMax(width,minimumWidth)+header->count()-1)
            std::cerr<<"header width "<<width<<", minimum "<<minimumWidth<<", sections "<<length<<'\n';
        check(length<=qMax(width,minimumWidth)+header->count()-1,
            "table headings fill the viewport without exceeding their minimum widths");
        check(length==width || table->horizontalScrollBar()->maximum()>0,
            "headings beyond the viewport remain reachable by scrolling");
        for (int column=0;column<header->count();++column)
            check(header->sectionSize(column)>=header->sectionSizeHint(column),"table heading is clipped");
        check(table->mapTo(&window,QPoint()).y() - tabs->tabBar()->mapTo(&window,QPoint()).y()
            >= tabs->tabBar()->height()+12,"table has space below the tab bar");
    };
    checkTable(tree);
    const auto originalSize=window.size();
    window.resize(480,originalSize.height());
    checkTable(tree);
    window.resize(originalSize);
    QTreeWidgetItem *lan = nullptr;
    for (int i = 0; i < tree->topLevelItemCount(); ++i) {
        auto *item = tree->topLevelItem(i);
        if (item->text(0) == "192.168.24.0/24") lan = item;
    }
    check(lan && lan->text(1).contains("LAN <bridge>&") && lan->text(1).contains("Route") && !lan->text(1).contains("OTHER")
          && lan->text(2).contains("TCP") && lan->text(2).contains("22")
          && lan->text(2).contains("ssh.campus.test") && lan->text(2).contains("192.168.24.53"),
          "Native source, protocol/port or DNS role lost in explanation");
    check(lan->toolTip(2)==lan->text(2), "Long overlap details became inaccessible in a narrow column");
    check(dns && tabs && dns->topLevelItemCount() == 9, "Native and reserved DNS namespace sources are reachable in a separate tab");
    // Overlaps wrap to extra lines at the default size and shrink again on a wide display.
    const auto rowHeight=[&]{return tree->visualItemRect(lan).height();};
    QCoreApplication::processEvents();
    const int wrappedHeight=rowHeight();
    window.resize(4*tree->fontMetrics().horizontalAdvance("Published DNS: ssh.campus.test → 192.168.24.12")+320,window.height());
    until([&]{return rowHeight()<wrappedHeight;});
    window.resize(originalSize);
    until([&]{return rowHeight()==wrappedHeight;});
    tabs->setCurrentIndex(1);
    checkTable(dns);
    QTreeWidgetItem *rootSource=nullptr, *hostSource=nullptr, *boundSource=nullptr, *localhostSource=nullptr;
    for (int i=0;i<dns->topLevelItemCount();++i) {
        auto *item=dns->topLevelItem(i);
        if (item->text(0).contains("root")) rootSource=item;
        else if (item->text(0)=="host") hostSource=item;
        else if (item->text(0)=="bound.test") boundSource=item;
        else if (item->text(0)=="localhost") localhostSource=item;
    }
    check(dns->isVisible() && rootSource && hostSource && boundSource && localhostSource
          && hostSource->text(1).contains("native expression") && boundSource->text(2).contains("LAN <bridge>&"),
          "DNS root, native NRPT expression or original interface source misrepresented");
    check(rootSource->text(3).isEmpty() && hostSource->text(3).contains("host*"),
          "Root became blanket protection, prefix became exact or reserved loopback name was lost");
    bool saved=false, current=false,effective=false,scoped=false;
    for(int i=0;i<dns->topLevelItemCount();++i) {
        auto *item=dns->topLevelItem(i);
        if(item->text(0)=="saved.test") saved=item->text(2).startsWith("Stored DNS:") && item->text(3).isEmpty();
        if(item->text(0).contains("root") && item->text(2).contains("State:")) current=item->text(2).startsWith("Active DNS:");
        if(item->text(0)=="static.active.test")effective=item->text(2).contains("Effective resolver 2")
            && item->text(2).contains("Ordinary queries") && item->text(3).contains("static.active.test");
        if(item->text(0)=="bound.test")scoped=item->text(2).contains("Interface queries") && item->text(2).contains("LAN <bridge>&") && item->text(3).isEmpty();
    }
    check(saved && current,"Stored and current macOS resolver inputs collapsed into one active claim");
    check(effective && scoped,"Effective ordinary/interface DNS scopes were hidden or misrepresented as the same name protection");
    auto *choose = window.findChild<QPushButton *>("chooseCampusAddress");
    auto *restore = window.findChild<QPushButton *>("restoreOriginalAddress");
    auto *preferenceStatus = window.findChild<QLabel *>("networkPolicyPreferenceStatus");
    auto lanRow = [&]() -> QTreeWidgetItem * {
        for (int i=0; i<tree->topLevelItemCount(); ++i)
            if (tree->topLevelItem(i)->text(0)=="192.168.24.0/24") return tree->topLevelItem(i);
        return nullptr;
    };
    tree->setCurrentItem(lanRow());
    const QPersistentModelIndex addressIndex=tree->indexFromItem(lanRow());
    const QPersistentModelIndex dnsIndex=dns->model()->index(0,0);
    window.hide();window.show();
    check(session.status() == CoreEngine::RequestStatus::Pending && tree->topLevelItemCount() == 3
          && tree->currentItem() && tree->currentItem()->text(0) == "192.168.24.0/24" && !choose->isEnabled(),
          "Native observation cleared the selected scope or enabled stale policy actions");
    if(app.arguments().size()==3 && app.arguments()[1]=="--catalog"){
        QTranslator translation;check(translation.load(app.arguments()[2]),"load the application catalog during refresh");
        app.installTranslator(&translation);QCoreApplication::sendPostedEvents(nullptr,QEvent::LanguageChange);
        check(QAccessible::queryAccessibleInterface(tree)->text(QAccessible::Name)==tabs->tabText(0)
            && QAccessible::queryAccessibleInterface(dns)->text(QAccessible::Name)==tabs->tabText(1),
            "the two policy tables are announced with their translated tab names");
        check(session.status()==CoreEngine::RequestStatus::Pending && !choose->isEnabled()
            && lanRow() && lanRow()->text(1).contains(QString::fromUtf8("路由记录"))
            && hostSource->text(1)==QString::fromUtf8("系统名称规则（原生表达式）")
            && status->text()==QString::fromUtf8("正在读取原网络与校园资源…"),
            "retained rows and pending status translate immediately without enabling stale actions");
        app.removeTranslator(&translation);QCoreApplication::sendPostedEvents(nullptr,QEvent::LanguageChange);
        check(session.status()==CoreEngine::RequestStatus::Pending && lanRow()->text(1).contains("Route")
            && status->text()=="Reading original networks and campus resources…",
            "English is restored in retained rows before the refresh completes");
    }
    until([&] { return session.status() == CoreEngine::RequestStatus::Success; });
    check(tree->currentItem() && tree->currentItem()->text(0) == "192.168.24.0/24" && choose->isEnabled(),
          "Settled observation lost the selected scope");
    check(addressIndex.isValid() && dnsIndex.isValid(),
        "an unchanged refresh preserves address and DNS rows instead of deleting and recreating them");
    int selectionChanges = 0;
    const auto selection = QObject::connect(tree, &QTreeWidget::currentItemChanged, &window, [&] { ++selectionChanges; });
    engine.lanName = "Renamed LAN";
    check(session.refresh(), "refresh a changed snapshot without reconnecting");
    until([&] { return session.status() == CoreEngine::RequestStatus::Success; });
    check(tree->currentItem() == lanRow() && lanRow()->text(1).contains(engine.lanName)
          && boundSource->text(2).contains(engine.lanName) && selectionChanges == 0,
          "a changed snapshot updates both tables without reselecting the unchanged scope");
    QObject::disconnect(selection);
    auto activeInput = [&]() -> QInputDialog * {
        for (auto *input : window.findChildren<QInputDialog *>()) if (input->isVisible()) return input;
        check(false, "Address action did not open its input");
        return nullptr;
    };
    auto acknowledge = [&](CoreEngine::RequestStatus result) {
        const auto policy = engine.lastPolicy;
        emit engine.policyUpdated(policy["generation"].toString(), policy["revision"].toString(), result);
    };
    tree->setCurrentItem(lanRow());
    check(choose && restore && preferenceStatus && engine.policies==0,
          "Inspection or selecting a scope wrote a policy without a confirmed address");
    tree->clearSelection();
    tree->setCurrentItem(nullptr);
    check(!choose->isEnabled() && !restore->isEnabled(), "Empty scope selection enabled address actions");
    tabs->setCurrentIndex(0);
    tree->setCurrentItem(lanRow());
    check(choose->isEnabled(), "Actual IPv4 scope did not enable explicit selection");
    choose->click();
    auto *input = activeInput(); input->setTextValue("127.0.0.1"); input->accept();
    check(engine.policies==0 && preferenceStatus->text().contains("192.168.24.0/24"),
          "Input escaped its selected original scope");
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    choose->click(); input=activeInput(); input->setTextValue("192.168.24.12");
    if(app.arguments().size()==3 && app.arguments()[1]=="--catalog"){
        QTranslator translation;check(translation.load(app.arguments()[2]),"load the actual application catalog");
        check(app.installTranslator(&translation),"activate Chinese with an address draft open");QCoreApplication::processEvents();
        check(window.windowTitle()==QString::fromUtf8("网络保护")
            && input->findChild<QDialogButtonBox *>()->standardButtons()==(QDialogButtonBox::Ok|QDialogButtonBox::Cancel)
            && input->windowTitle()==QString::fromUtf8("选择校园地址") && input->textValue()=="192.168.24.12"
            && tree->currentItem() && tree->currentItem()->text(0)=="192.168.24.0/24"
            && engine.policies==0 && input->isVisible(),"language switching preserves the address draft, scope and policy generation without applying it");
        capture("zh");
        app.removeTranslator(&translation);QCoreApplication::processEvents();
        check(input->windowTitle()=="Use campus address" && input->textValue()=="192.168.24.12"
            && window.windowTitle()=="Network protection","English is restored without replacing the active editor");
    }
    input->accept();
    check(engine.policies==1 && session.isPolicyUpdating() && session.campusAddresses().isEmpty()
          && !choose->isEnabled() && !restore->isEnabled() && lanRow()->text(3).isEmpty(),
          "UI published or allowed another unconfirmed preference");
    acknowledge(CoreEngine::RequestStatus::Success);
    check(session.campusAddresses()==QJsonArray{"192.168.24.12"} && lanRow()->text(3)=="192.168.24.12/32" && restore->isEnabled(),
          "Confirmed exact preference was not displayed or reversible");
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    tabs->setCurrentIndex(0);
    choose->click(); input=activeInput(); input->setTextValue("192.168.24.13"); input->accept();
    check(engine.policies==2, "Second explicit selection did not reach the core");
    acknowledge(CoreEngine::RequestStatus::Failed);
    check(session.campusAddresses()==QJsonArray{"192.168.24.12"} && !lanRow()->text(3).contains("192.168.24.13")
          && preferenceStatus->text().contains("could not be applied"), "Failed preference replaced the confirmed UI state");
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    fail = true;
    check(session.refresh(),"simulate an automatic observation");
    until([&] { return session.status() == CoreEngine::RequestStatus::Failed; });
    check(tree->topLevelItemCount() == 0 && dns->topLevelItemCount() == 0 && retry->isVisible() && retry->isEnabled(),
        "failed observation clears stale results and exposes retry");
    check(!choose->isEnabled() && restore->isEnabled(), "Failed DNS inspection disabled owned recovery or enabled a new choice");
    restore->click(); input=activeInput();
    check(input->textValue()=="192.168.24.12", "Recovery offered something other than confirmed exceptions");
    input->accept();
    check(engine.policies==3 && session.isPolicyUpdating(), "Owned recovery did not run after failed inspection");
    acknowledge(CoreEngine::RequestStatus::Success);
    check(session.campusAddresses().isEmpty() && !restore->isEnabled() && tree->topLevelItemCount()==0
          && session.status()==CoreEngine::RequestStatus::Failed, "Recovery invented successful inspection or retained the exception");
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    fail = false;
    retry->click();
    until([&] { return session.status() == CoreEngine::RequestStatus::Success; });
    check(tree->topLevelItemCount() == 3 && retry->isHidden(), "Retry did not restore complete inspection");
    tree->setCurrentItem(lanRow()); choose->click();
    QPointer<QInputDialog> oldInput=activeInput(); oldInput->setTextValue("192.168.24.14");
    emit engine.sessionStarted("2");
    if (oldInput) oldInput->accept();
    check(engine.policies==3 && session.campusAddresses().isEmpty(), "Old generation input changed the new session");
    emit engine.connectionEstablished();
    until([&] { return session.status()==CoreEngine::RequestStatus::Success; });
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    check(!session.policyStatus(), "New session retained a previous policy result");
    tree->setCurrentItem(lanRow()); choose->click();
    input=activeInput(); input->setTextValue("192.168.24.15"); input->accept();
    acknowledge(CoreEngine::RequestStatus::Unavailable);
    check(engine.policies==4 && session.campusAddresses().isEmpty() && !restore->isEnabled()
          && preferenceStatus->text().contains("cannot be updated"), "Unavailable first update was hidden as an untouched policy");
    engine.stop();
    check(tree->topLevelItemCount() == 0 && dns->topLevelItemCount() == 0 && retry->isHidden() && engine.policies == 4,
          "Stop changed routing preference or retained disconnected facts");
    fail = false;
    emit engine.sessionStarted("3");emit engine.connectionEstablished();
    until([&]{return session.status()==CoreEngine::RequestStatus::Success;});
    check(session.setCampusAddress("192.168.24.12",true), "Name UI fixture chooses an unrelated address");
    acknowledge(CoreEngine::RequestStatus::Success);
    auto *chooseName=window.findChild<QPushButton *>("chooseCampusName");
    auto *restoreName=window.findChild<QPushButton *>("restoreOriginalName");
    auto *nameChoices=window.findChild<QLabel *>("networkPolicyCampusNames");
    check(chooseName && restoreName && nameChoices && chooseName->isEnabled() && !restoreName->isEnabled(),
          "Concrete name actions unavailable or invented an effective exception");
    const auto nameStart=engine.policies;
    tabs->setCurrentIndex(1);
    chooseName->click();input=activeInput();input->setTextValue("*.mesh.test");input->accept();
    check(engine.policies==nameStart && session.campusNames().isEmpty(), "Name input accepted a namespace wildcard");
    QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    chooseName->click();input=activeInput();input->setTextValue("HOST.Mesh.Test.");input->accept();
    check(engine.policies==nameStart+1 && session.isPolicyUpdating() && !chooseName->isEnabled()
          && !restoreName->isEnabled() && !nameChoices->text().contains("host.mesh.test"),
          "Pending name choice published or another write remained enabled");
    acknowledge(CoreEngine::RequestStatus::Success);
    check(session.campusNames()==QJsonArray{"host.mesh.test"} && restoreName->isEnabled()
          && nameChoices->text().contains("host.mesh.test") && nameChoices->textFormat()==Qt::PlainText
          && session.campusAddresses()==QJsonArray{"192.168.24.12"}, "Confirmed name display lost normalization or changed its address");
    check(preferenceStatus->isVisible() && preferenceStatus->text().contains("IPv4 1")
        && preferenceStatus->text().contains("Names 1"),"the summary includes confirmed exceptions on both tabs");
    capture("dns");
    tabs->setCurrentIndex(0);
    capture("addresses");
    tabs->setCurrentIndex(1);
    QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    fail = true;check(session.refresh(),"simulate an automatic DNS observation failure");
    until([&]{return session.status()==CoreEngine::RequestStatus::Failed;});
    until([&]{return dns->verticalScrollBar()->maximum()==0;});
    check(dns->topLevelItemCount()==0 && retry->isVisible() && retry->isEnabled()
        && window.rect().contains(QRect(retry->mapTo(&window,QPoint()),retry->size())),
        "an empty DNS table keeps Retry visible after clearing its scroll range");
    capture("retry");
    check(!chooseName->isEnabled() && restoreName->isEnabled() && nameChoices->text().contains("host.mesh.test"),
          "Failed inspection enabled a new name or hid confirmed recovery");
    tabs->setCurrentIndex(1);restoreName->click();input=activeInput();
    check(input->textValue()=="host.mesh.test","Name recovery offered unowned names");input->accept();
    acknowledge(CoreEngine::RequestStatus::Failed);
    check(restoreName->isEnabled() && nameChoices->text().contains("host.mesh.test") && preferenceStatus->text().contains("could not be applied"),
          "Failed name recovery discarded the effective choice");
    QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    restoreName->click();input=activeInput();input->accept();acknowledge(CoreEngine::RequestStatus::Success);
    check(session.campusNames().isEmpty() && !restoreName->isEnabled() && !nameChoices->text().contains("host.mesh.test")
          && session.campusAddresses()==QJsonArray{"192.168.24.12"},"Name recovery retained its exception or damaged unrelated choices");
    QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    fail = false;retry->click();until([&]{return session.status()==CoreEngine::RequestStatus::Success;});
    chooseName->click();QPointer<QInputDialog> oldNameInput=activeInput();oldNameInput->setTextValue("old.mesh.test");
    const auto beforeNameGeneration=engine.policies;emit engine.sessionStarted("4");
    if(oldNameInput)oldNameInput->accept();
    check(engine.policies==beforeNameGeneration && session.campusNames().isEmpty(), "Old name editor changed a new session");
    emit engine.connectionEstablished();until([&]{return session.status()==CoreEngine::RequestStatus::Success;});
    QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
    chooseName->click();input=activeInput();input->setTextValue("host.mesh.test");input->accept();
    engine.stop();acknowledge(CoreEngine::RequestStatus::Success);
    check(session.campusNames().isEmpty() && !chooseName->isEnabled() && !restoreName->isEnabled() && nameChoices->text().isEmpty(),
          "Stopped name choice accepted late confirmation or retained actionable display");

    Engine detachedEngine;
    auto owned = std::make_unique<NetworkPolicySession>(&detachedEngine, readDns);
    NetworkPolicyWindow detached(owned.get());
    detached.show();
    emit detachedEngine.sessionStarted("1");
    emit detachedEngine.connectionEstablished();
    until([&] { return owned->status() == CoreEngine::RequestStatus::Success; });
    auto *detachedTree=detached.findChild<QTreeWidget *>("networkPolicyTargets");
    for (int i=0; i<detachedTree->topLevelItemCount(); ++i)
        if (detachedTree->topLevelItem(i)->text(0)=="192.168.24.0/24") detachedTree->setCurrentItem(detachedTree->topLevelItem(i));
    detached.findChild<QPushButton *>("chooseCampusAddress")->click();
    QPointer<QInputDialog> detachedInput=detached.findChild<QInputDialog *>();
    check(detachedInput && detachedInput->isVisible(), "Detached window input was not opened");
    owned.reset();
    if (detachedInput) { detachedInput->setTextValue("192.168.24.12"); detachedInput->accept(); }
    check(!detached.isVisible() && detached.findChild<QTreeWidget *>("networkPolicyTargets")->topLevelItemCount() == 0
          && detached.findChild<QTreeWidget *>("networkPolicyDnsNamespaces")->topLevelItemCount() == 0
          && detached.findChild<QPushButton *>("retryNetworkPolicy")->isHidden() && detachedEngine.policies==0,
          "Destroyed model retained stale network details in its window");
    std::cout << "PASS: network sources, exact confirmed choices, failure recovery, stale input and owned window lifecycle\n";
    return 0;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
