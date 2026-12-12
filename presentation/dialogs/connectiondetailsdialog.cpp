#include "connectiondetailsdialog.h"
#include "application/applicationlogger.h"
#include "application/networkpolicysession.h"
#include "infrastructure/logging/applicationlogfile.h"
#include "presentation/coordinators/connectiondiagnostics.h"
#include "presentation/presentationhelpers.h"
#include "ui_connectiondetailsdialog.h"

#include <QApplication>
#include <QDesktopServices>
#include <QEvent>
#include <QFileInfo>
#include <QFontDatabase>
#include <QHeaderView>
#include <QMenu>
#include <QStyledItemDelegate>
#include <QTabBar>

using PresentationHelpers::PromptDialog;

namespace {
constexpr int LogLimit = 1000;

class ReportValueDelegate final : public QStyledItemDelegate {
public:
    explicit ReportValueDelegate(QTreeWidget *tree) : QStyledItemDelegate(tree), tree(tree) {}
    QSize sizeHint(const QStyleOptionViewItem &option,const QModelIndex &index) const override {
        // Measure at the width used for painting, inside the style's item padding.
        auto cell=option;
        initStyleOption(&cell,index);
        cell.features |= QStyleOptionViewItem::WrapText;
        cell.rect=QRect(0,0,tree->columnWidth(index.column()),tree->viewport()->height());
        cell.rect=tree->style()->subElementRect(QStyle::SE_ItemViewItemText,&cell,tree);
        return QStyledItemDelegate::sizeHint(cell,index);
    }
private:
    QTreeWidget *tree;
};
}

ConnectionDetailsDialog::ConnectionDetailsDialog(ConnectionDiagnostics *diagnostics, NetworkPolicySession *policy,
    ApplicationLogger *logger, ApplicationLogFile *logFile, QWidget *parent)
    : QDialog(parent), diagnostics(diagnostics), policy(policy), logFile(logFile)
{
    connect(logger,&ApplicationLogger::entryAdded,this,[this](const QString &entry) {
        if (entry.contains(u'\n')) pendingLogEntries.append(entry.split(u'\n'));
        else pendingLogEntries.append(entry);
        if (pendingLogEntries.size() > LogLimit)
            pendingLogEntries.remove(0, pendingLogEntries.size() - LogLimit);
        if (ui && ui->logPlainTextEdit->isVisible() && !logFlushTimer.isActive())
            logFlushTimer.start();
    });
}

void ConnectionDetailsDialog::setupUi()
{
    ui=std::make_unique<Ui::ConnectionDetailsDialog>();
    ui->setupUi(this);
    ui->profileDetailLabel->setText(summary);
    ui->statusDetailLabel->setText(status);
    ui->logPlainTextEdit->setMaximumBlockCount(LogLimit);
    resize(640,568);
    ui->logPlainTextEdit->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    for (auto *report : {ui->diagnosticReport,ui->routeReport}) {
        report->header()->setSectionResizeMode(0,QHeaderView::ResizeToContents);
        report->header()->setSectionResizeMode(1,QHeaderView::Stretch);
        report->setSelectionMode(QAbstractItemView::NoSelection);
        report->setFocusPolicy(Qt::TabFocus);
        report->setItemDelegateForColumn(1,new ReportValueDelegate(report));
        // A stretched column normally repaints with the cached row heights.
        connect(report->header(),&QHeaderView::sectionResized,report,&QTreeWidget::doItemsLayout,Qt::QueuedConnection);
    }
    const auto refreshVisible=[this] {
        if (!this->diagnostics->routeAvailable()) ui->routeHost->setText({});
        if (ui->overviewTab->isVisible()) updateDiagnostics();
        if (ui->routeTab->isVisible()) updateRoute();
    };
    connect(diagnostics,&ConnectionDiagnostics::changed,this,refreshVisible);
    connect(ui->detailsTabs,&QTabWidget::currentChanged,this,[this,refreshVisible] {
        refreshVisible();
        if (ui->logPlainTextEdit->isVisible()) flushLog();
    });
    connect(ui->refreshDiagnosticsButton,&QPushButton::clicked,policy,&NetworkPolicySession::refresh);
    PresentationHelpers::setButtonIcon(ui->refreshDiagnosticsButton,":/resource/refresh.svg");
    PresentationHelpers::setButtonIcon(ui->diagnosticRulesButton,":/resource/rules.svg");
    connect(ui->diagnosticRulesButton,&QPushButton::clicked,this,&ConnectionDetailsDialog::networkProtectionRequested);
    PresentationHelpers::setButtonIcon(ui->copyDiagnosticsButton,":/resource/copy.svg");
    const auto copy=PresentationHelpers::copyWithFeedback(ui->copyDiagnosticsButton);
    const auto copyReport=[this,copy] {
        copy(this->diagnostics->report());
    };
    copyMenu=new QMenu(ui->copyDiagnosticsButton);
    connect(copyMenu,&QMenu::aboutToShow,this,[this,copy,copyReport] {
        copyMenu->clear();
        const auto endpoints=this->diagnostics->localEndpoints();
        if (!endpoints.socksBind.isEmpty()) {
            copyMenu->addAction(tr("SOCKS5 URL · %1").arg(endpoints.socksBind),this,[this,copy] {
                const auto address=this->diagnostics->localEndpoints().socksBind;
                if (!address.isEmpty()) copy("socks5h://"+address);
            });
            if (!endpoints.httpBind.isEmpty())
                copyMenu->addAction(tr("HTTP URL · %1").arg(endpoints.httpBind),this,[this,copy] {
                    const auto address=this->diagnostics->localEndpoints().httpBind;
                    if (!address.isEmpty()) copy("http://"+address);
                });
            copyMenu->addSeparator();
        }
        copyMenu->addAction(tr("Diagnostic summary"),this,copyReport);
    });
    connect(ui->copyDiagnosticsButton,&QPushButton::clicked,this,[this,copyReport] {
        if (!ui->copyDiagnosticsButton->menu()) copyReport();
    });

    PresentationHelpers::setButtonIcon(ui->routeButton,":/resource/network.svg");
    const auto edited=[this] {
        this->diagnostics->clearRoute();
        updateRoute();
    };
    connect(ui->routeHost,&QLineEdit::textChanged,this,edited);
    connect(ui->routeProtocol,&QComboBox::currentIndexChanged,this,edited);
    connect(ui->routePort,&QSpinBox::valueChanged,this,edited);
    connect(ui->routeHost,&QLineEdit::returnPressed,ui->routeButton,&QPushButton::click);
    connect(ui->routeButton,&QPushButton::clicked,this,[this] {
        ui->routeHost->setText(ui->routeHost->text().trimmed());
        ui->routeHost->setCursorPosition(0);
        this->diagnostics->describeRoute(ui->routeHost->text(),ui->routeProtocol->currentText().toLower(),ui->routePort->value());
    });
    connect(this,&QDialog::finished,this,[this] { ui->routeHost->setText({}); });

    logFlushTimer.setSingleShot(true);
    connect(&logFlushTimer,&QTimer::timeout,this,[this] {
        if (ui->logPlainTextEdit->isVisible()) flushLog();
    });
    PresentationHelpers::setButtonIcon(ui->openLogPushButton,":/resource/folder.svg");
    PresentationHelpers::setButtonIcon(ui->copyLogPushButton,":/resource/copy.svg");
    PresentationHelpers::setButtonIcon(ui->clearLogPushButton,":/resource/clear.svg");
    connect(ui->openLogPushButton,&QPushButton::clicked,this,&ConnectionDetailsDialog::openLogFile);
    connect(ui->clearLogPushButton,&QPushButton::clicked,this,&ConnectionDetailsDialog::clearLog);
    connect(ui->copyLogPushButton,&QPushButton::clicked,this,[this,copyLog=PresentationHelpers::copyWithFeedback(ui->copyLogPushButton)] {
        flushLog();
        copyLog(ui->logPlainTextEdit->toPlainText());
    });
}

ConnectionDetailsDialog::~ConnectionDetailsDialog() = default;

void ConnectionDetailsDialog::openDetails()
{
    if (!ui) setupUi();
    if (!isVisible()) {
        ui->detailsTabs->setCurrentIndex(0);
        ui->diagnosticReport->scrollToTop();
        ui->detailsTabs->tabBar()->setFocus();
    }
    if (ui->overviewTab->isVisibleTo(this)) updateDiagnostics();
    PresentationHelpers::activateWindow(this);
}

void ConnectionDetailsDialog::changeEvent(QEvent *event)
{
    QDialog::changeEvent(event);
    if (!ui || event->type()!=QEvent::LanguageChange) return;
    ui->retranslateUi(this);
    if (ui->overviewTab->isVisible()) updateDiagnostics();
    if (ui->routeTab->isVisible()) updateRoute();
}

void ConnectionDetailsDialog::updateRoute()
{
    const auto available=diagnostics->routeAvailable();
    ui->routeHost->setEnabled(available);
    ui->routePort->setEnabled(available);
    ui->routeProtocol->setEnabled(available);
    ui->routeButton->setEnabled(available && !diagnostics->routePending() && !ui->routeHost->text().trimmed().isEmpty());
    const auto message=diagnostics->routeMessage();
    ui->routeMessage->setText(message);
    ui->routeMessage->setVisible(!message.isEmpty());
    ui->routeReport->setVisible(message.isEmpty());
    QList<QStringList> rows;
    for (const auto &field:diagnostics->routeFields()) rows.append({field.label,field.value});
    PresentationHelpers::setTreeRows(ui->routeReport,rows);
}

void ConnectionDetailsDialog::setConnectionSummary(const QString &text)
{
    summary=text;
    if (ui) ui->profileDetailLabel->setText(text);
}

void ConnectionDetailsDialog::setConnectionStatus(const QString &text)
{
    status=text;
    if (ui) ui->statusDetailLabel->setText(text);
}

void ConnectionDetailsDialog::setClashDestinations(const QJsonObject &destinations)
{
    if (clashDestinations==destinations) return;
    clashDestinations=destinations;
    if (ui && ui->overviewTab->isVisible()) updateDiagnostics();
}

void ConnectionDetailsDialog::updateDiagnostics()
{
    QList<QStringList> rows;
    const auto fields = diagnostics->fields();
    for (const auto &field:fields) rows.append(QStringList{field.label,field.value});
    // Keep configured targets out of the shareable diagnostic summary.
    if (!clashDestinations.isEmpty()) {
        const auto label=[](const QJsonValue &status) {
            if (status=="included") return tr("Included");
            if (status=="covered") return tr("Already covered");
            if (status=="dns_unavailable") return tr("No DNS answer");
            if (status=="unauthorized") return tr("No gateway grant");
            if (status=="sign_in") return tr("Sign-in address");
            if (status=="protected") return tr("Protected");
            return tr("Excluded");
        };
        const auto summary=rows.size();
        qsizetype included=0,covered=0;
        for (auto it=clashDestinations.constBegin();it!=clashDestinations.constEnd();++it) {
            if (it.value()=="included") ++included;
            if (it.value()=="covered") ++covered;
            rows.append({label(it.value()),it.key()});
        }
        rows.insert(summary,QStringList{tr("Clash export"),tr("%1 added · %2 already covered · %3 skipped")
            .arg(included).arg(covered).arg(clashDestinations.size()-included-covered)});
    }
    if (PresentationHelpers::setTreeRows(ui->diagnosticReport,rows)) {
        for (int i = 0; i < rows.size(); ++i) {
            const auto code = fields.value(i).code;
            auto *item = ui->diagnosticReport->topLevelItem(i);
            item->setData(1,Qt::AccessibleDescriptionRole,code);
            if (!code.isEmpty()) item->setToolTip(1,item->text(1)+" · "+code);
        }
    }
    const auto local=diagnostics->usesLocalProxy();
    const auto endpoints=diagnostics->localEndpoints();
    ui->diagnosticRulesButton->setVisible(!local);
    ui->refreshDiagnosticsButton->setVisible(!local);
    const bool ready=!endpoints.socksBind.isEmpty();
    ui->proxySetupHelp->setVisible(ready);
    if (!ready) copyMenu->close();
    if (bool(ui->copyDiagnosticsButton->menu())!=ready)
        ui->copyDiagnosticsButton->setMenu(ready ? copyMenu : nullptr);
    ui->copyDiagnosticsButton->setText(ready ? tr("Copy") : tr("Copy diagnostics"));
    ui->refreshDiagnosticsButton->setEnabled(!policy->currentGeneration().isEmpty() && !policy->isBusy());
}

void ConnectionDetailsDialog::openLogFile()
{
    const auto path=logFile->filePath();
    if (QFileInfo::exists(path)) QDesktopServices::openUrl(QUrl::fromLocalFile(path));
    else PresentationHelpers::showMessage(this,tr("Log file"),tr("The log file could not be created."),PromptDialog::Tone::Warning);
}

void ConnectionDetailsDialog::flushLog()
{
    logFlushTimer.stop();
    if (pendingLogEntries.isEmpty()) return;
    const auto text=pendingLogEntries.join(u'\n');
    pendingLogEntries.clear();
    ui->logPlainTextEdit->appendPlainText(text);
}

void ConnectionDetailsDialog::clearLog()
{
    logFlushTimer.stop();
    pendingLogEntries.clear();
    if (ui) ui->logPlainTextEdit->clear();
}

void ConnectionDetailsDialog::resetLog()
{
    clearLog();
    pendingLogEntries.append(ConnectionDiagnostics::environment());
    if (ui && ui->logPlainTextEdit->isVisible()) flushLog();
}
