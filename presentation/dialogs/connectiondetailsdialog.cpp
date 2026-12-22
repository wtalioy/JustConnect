#include "connectiondetailsdialog.h"
#include "application/applicationlogger.h"
#include "application/networkpolicysession.h"
#include "infrastructure/logging/applicationlogfile.h"
#include "presentation/coordinators/connectiondiagnostics.h"
#include "presentation/presentationhelpers.h"
#include "presentation/widgets/wrappeditemdelegate.h"
#include "ui_connectiondetailsdialog.h"

#include <QApplication>
#include <QDesktopServices>
#include <QEvent>
#include <QFileInfo>
#include <QFontDatabase>
#include <QHeaderView>
#include <QRegularExpression>
#include <QScrollBar>
#include <QTabBar>

using PresentationHelpers::PromptDialog;

namespace {
constexpr int LogLimit = 1000;

// Compact only the view. The clipboard keeps the date, connection ID and original message.
void appendLogLine(QTextCursor &cursor, const QString &entry, const QTextBlockFormat &timed)
{
    static const QRegularExpression prefix(QStringLiteral(
        R"(^\[([A-Z]+)\] \d{4}/\d{2}/\d{2} (\d{2}:\d{2}:\d{2}\.\d{3}) (?:connection=[0-9a-f]{8} event=)?)"));
    const auto match = prefix.match(entry);
    const bool structured = match.hasMatch();
    const auto row = structured ? timed : QTextBlockFormat{};
    if (cursor.atStart()) cursor.setBlockFormat(row);
    else cursor.insertBlock(row);
    if (structured) {
        QTextCharFormat format;
        format.setForeground(QColor("#616b7c"));
        cursor.insertText(match.captured(2) + "  ", format);
        auto level = match.captured(1);
        if (level == "WARNING") level = "WARN";
        if (level == "CRITICAL") level = "ERROR";
        if (level == "WARN") format.setForeground(QColor("#835b1d"));
        else if (level == "ERROR" || level == "FATAL") format.setForeground(QColor("#a52a36"));
        else if (level == "CORE") format.setForeground(QColor("#4659bb"));
        cursor.insertText(level.leftJustified(7), format);
    }
    cursor.insertText(structured ? entry.mid(match.capturedEnd()) : entry, QTextCharFormat{});
}
}

ConnectionDetailsDialog::ConnectionDetailsDialog(ConnectionDiagnostics *diagnostics, NetworkPolicySession *policy,
    ApplicationLogger *logger, ApplicationLogFile *logFile, QWidget *parent)
    : QDialog(parent), diagnostics(diagnostics), policy(policy), logFile(logFile)
{
    connect(logger,&ApplicationLogger::entryAdded,this,[this](const QString &entry) {
        const auto before = logEntries.size();
        if (entry.contains(u'\n')) logEntries.append(entry.split(u'\n'));
        else logEntries.append(entry);
        pendingLines = qMin<qsizetype>(LogLimit, pendingLines + logEntries.size() - before);
        if (logEntries.size() > LogLimit)
            logEntries.remove(0, logEntries.size() - LogLimit);
        if (ui && ui->logView->isVisible() && !logFlushTimer.isActive())
            logFlushTimer.start();
    });
}

void ConnectionDetailsDialog::setupUi()
{
    ui=std::make_unique<Ui::ConnectionDetailsDialog>();
    ui->setupUi(this);
    ui->profileDetailLabel->setText(summary);
    ui->logView->document()->setMaximumBlockCount(LogLimit);
    resize(640,568);
    ui->logView->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    for (auto *report : {ui->diagnosticReport,ui->routeReport}) {
        report->header()->setSectionResizeMode(0,QHeaderView::ResizeToContents);
        report->header()->setSectionResizeMode(1,QHeaderView::Stretch);
        report->setSelectionMode(QAbstractItemView::NoSelection);
        report->setFocusPolicy(Qt::TabFocus);
        report->setItemDelegateForColumn(1,new WrappedItemDelegate(report));
    }
    const auto refreshVisible=[this] {
        if (!this->diagnostics->routeAvailable()) ui->routeHost->setText({});
        if (ui->overviewTab->isVisible()) updateDiagnostics();
        if (ui->routeTab->isVisible()) updateRoute();
    };
    connect(diagnostics,&ConnectionDiagnostics::changed,this,refreshVisible);
    connect(ui->detailsTabs,&QTabWidget::currentChanged,this,[this,refreshVisible] {
        refreshVisible();
        if (ui->logView->isVisible()) flushLog();
    });
    connect(ui->refreshDiagnosticsButton,&QPushButton::clicked,policy,&NetworkPolicySession::refresh);
    PresentationHelpers::setButtonIcon(ui->refreshDiagnosticsButton,":/resource/refresh.svg");
    PresentationHelpers::setButtonIcon(ui->diagnosticRulesButton,":/resource/rules.svg");
    connect(ui->diagnosticRulesButton,&QPushButton::clicked,this,&ConnectionDetailsDialog::networkProtectionRequested);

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
        if (ui->logView->isVisible()) flushLog();
    });
    PresentationHelpers::setButtonIcon(ui->openLogPushButton,":/resource/folder.svg");
    PresentationHelpers::setButtonIcon(ui->copyLogPushButton,":/resource/copy.svg");
    PresentationHelpers::setButtonIcon(ui->clearLogPushButton,":/resource/clear.svg");
    connect(ui->openLogPushButton,&QPushButton::clicked,this,&ConnectionDetailsDialog::openLogFile);
    connect(ui->clearLogPushButton,&QPushButton::clicked,this,&ConnectionDetailsDialog::resetLog);
    connect(ui->copyLogPushButton,&QPushButton::clicked,this,[this,copyLog=PresentationHelpers::copyWithFeedback(ui->copyLogPushButton)] {
        flushLog();
        auto log=this->diagnostics->report();
        if (!logEntries.isEmpty()) log += "\n\n" + logEntries.join(u'\n');
        copyLog(log);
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
    // Export targets belong in the local overview only.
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
    PresentationHelpers::setTreeRows(ui->diagnosticReport,rows);
    for (int i = 0; i < rows.size(); ++i) {
        const auto code = i<fields.size() ? fields[i].code : QString();
        auto *item = ui->diagnosticReport->topLevelItem(i);
        if (item->data(1,Qt::AccessibleDescriptionRole).toString()!=code)
            item->setData(1,Qt::AccessibleDescriptionRole,code);
    }
    const auto local=diagnostics->usesLocalProxy();
    ui->diagnosticRulesButton->setVisible(!local);
    ui->refreshDiagnosticsButton->setVisible(!local);
    ui->proxySetupHelp->setVisible(diagnostics->localProxyReady());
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
    if (!pendingLines) return;
    auto *view = ui->logView;
    auto *scroll = view->verticalScrollBar();
    const bool follow = scroll->value() == scroll->maximum() && !view->textCursor().hasSelection();
    const auto indent = QFontMetricsF(view->font()).horizontalAdvance("00:00:00.000  ERROR  ");
    QTextBlockFormat timed;
    timed.setLeftMargin(indent);
    timed.setTextIndent(-indent);
    timed.setLineHeight(120, QTextBlockFormat::ProportionalHeight);
    QTextCursor cursor(view->document());
    cursor.movePosition(QTextCursor::End);
    cursor.beginEditBlock();
    for (auto i = logEntries.size() - pendingLines; i < logEntries.size(); ++i)
        appendLogLine(cursor, logEntries.at(i), timed);
    pendingLines = 0;
    cursor.endEditBlock();
    if (follow) scroll->setValue(scroll->maximum());
}

void ConnectionDetailsDialog::resetLog()
{
    logFlushTimer.stop();
    logEntries.clear();
    pendingLines=0;
    if (ui) ui->logView->clear();
}
