#include "presentationhelpers.h"

#include <QApplication>
#include <QAccessibleAnnouncementEvent>
#if QT_VERSION >= QT_VERSION_CHECK(6, 12, 0)
#include <QAccessibilityHints>
#endif
#include <QClipboard>
#include <QDate>
#include <QDialog>
#include <QDialogButtonBox>
#include <QEvent>
#include <QFormLayout>
#include <QLabel>
#include <QLocale>
#include <QProgressBar>
#include <QPushButton>
#include <QScreen>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPixmap>
#include <QWidget>
#include <QAction>
#include <QIcon>
#include <QLineEdit>
#include <QKeySequence>
#include <QAbstractButton>
#include <QIconEngine>
#include <QPainter>
#include <QStyle>
#include <QStyleHints>
#include <QVariantAnimation>
#include <QTreeWidget>
#include <QSignalBlocker>
#include <utility>

void PresentationHelpers::alignFormLabels(QWidget *page)
{
    QList<QWidget *> labels;
    int width=0;
    for (auto *form:page->findChildren<QFormLayout *>()) {
        // WrapLongRows counts the label width but omits horizontal form spacing.
        form->setHorizontalSpacing(0);
        for (int row=0;row<form->rowCount();++row) {
            auto *item=form->itemAt(row,QFormLayout::LabelRole);
            if (!item || !item->widget()) continue;
            auto *label=item->widget();
            label->setContentsMargins(0,0,12,0);
            label->setSizePolicy(QSizePolicy::Preferred,QSizePolicy::Expanding);
            label->setMinimumWidth(0);
            width=qMax(width,label->sizeHint().width());
            labels.append(label);
        }
    }
    for (auto *label:labels) label->setMinimumWidth(width);
}

void PresentationHelpers::blendWindowTitleBar(QWidget &window)
{
#ifdef Q_OS_MACOS
    window.setWindowFlags(window.windowFlags() | Qt::ExpandedClientAreaHint | Qt::NoTitleBarBackgroundHint);
#else
    Q_UNUSED(window)
#endif
}

PresentationHelpers::ContentDialog::ContentDialog(QWidget *parent) : QDialog(parent)
{
    setWindowFlag(Qt::WindowContextHelpButtonHint,false);
    blendWindowTitleBar(*this);
}

void PresentationHelpers::ContentDialog::fitHeight()
{
    auto *content = layout();
    content->invalidate();
    const auto height = content->heightForWidth(contentsRect().width());
    const auto margins = contentsMargins();
    setFixedHeight((height>=0 ? height : content->sizeHint().height()) + margins.top() + margins.bottom());
}

void PresentationHelpers::ContentDialog::changeEvent(QEvent *event)
{
    QDialog::changeEvent(event);
    if (event->type() == QEvent::ContentsRectChange && layout()) fitHeight();
}

namespace {
class ButtonIcon final : public QIconEngine {
public:
    explicit ButtonIcon(const QString &path) : icon(path) {}
    QIconEngine *clone() const override {return new ButtonIcon(*this);}
    void paint(QPainter *painter,const QRect &rect,QIcon::Mode mode,QIcon::State state) override {
        auto glyph=rect;glyph.setWidth(qRound(rect.width()*18.0/22.0));
        icon.paint(painter,glyph,Qt::AlignCenter,mode,state);
    }
    QPixmap pixmap(const QSize &size,QIcon::Mode mode,QIcon::State state) override {
        QPixmap result(size);result.fill(Qt::transparent);QPainter painter(&result);
        paint(&painter,QRect(QPoint(),size),mode,state);return result;
    }
private:
    QIcon icon;
};
}

PresentationHelpers::PromptDialog::PromptDialog(QWidget *parent,const QString &title,const QString &body,
    Tone tone,const QString &primaryText,bool cancellable)
    : ContentDialog(parent), promptTone(tone), heading(new QLabel(this)), bodyLabel(new QLabel(this)),
      primary(new QPushButton(this)), buttons(new QBoxLayout(QBoxLayout::LeftToRight))
{
    setObjectName("actionPrompt");
    setWindowTitle(QApplication::applicationDisplayName());
    setFixedWidth(qMin(504,screen()->availableGeometry().width()-32));
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(26,24,26,24);
    layout->setSpacing(22);

    auto *row = new QHBoxLayout;
    row->setSpacing(16);
    auto *icon = new QLabel(this);
    icon->setObjectName("promptIcon");
    icon->setFixedSize(44,44);
    const auto artwork = tone==Tone::Update ? ":/resource/app-icon.svg"
        : tone==Tone::Question ? ":/resource/prompt-question.svg"
        : tone==Tone::Warning || tone==Tone::Critical ? ":/resource/prompt-warning.svg"
        : ":/resource/prompt-info.svg";
    icon->setPixmap(QIcon(artwork).pixmap(icon->size(),devicePixelRatioF()));
    row->addWidget(icon,0,Qt::AlignTop);

    auto *copy = new QVBoxLayout;
    copy->setSpacing(6);
    heading->setObjectName("promptHeading");
    bodyLabel->setObjectName("promptBody");
    for (auto *label : {heading,bodyLabel}) {
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
        copy->addWidget(label);
    }
    row->addLayout(copy,1);
    layout->addLayout(row);

    buttons->setSpacing(8);
    buttons->addStretch();
    const auto addButton = [this](QPushButton *button,bool emphasized) {
        button->setProperty("promptPrimary",emphasized);
        button->setAutoDefault(false);
        buttons->addWidget(button);
    };
    if (cancellable) {
        dismiss = new QPushButton(this);
        addButton(dismiss,false);
        connect(dismiss,&QPushButton::clicked,this,&QDialog::reject);
    }
    addButton(primary,true);
    connect(primary,&QPushButton::clicked,this,&QDialog::accept);
    auto *defaultButton = dismiss && tone!=Tone::Update ? dismiss : primary;
    defaultButton->setDefault(true);
    // Keep the initial focus ring off the buttons until the user navigates to one.
    heading->setFocusPolicy(Qt::ClickFocus);
    if (dismiss) setTabOrder({heading,dismiss,primary});
    heading->setFocus(Qt::OtherFocusReason);
    layout->addLayout(buttons);
    ensurePolished();
    setContent(title,body,primaryText);
}

void PresentationHelpers::PromptDialog::setContent(const QString &title,const QString &body,const QString &primaryText)
{
    setAccessibleName(title);
    heading->setText(title);
    bodyLabel->setText(body);
    primary->setText(primaryText.isEmpty() ? tr("OK") : primaryText);
    if (dismiss) dismiss->setText(tr("Cancel"));
    fitContent();
}

void PresentationHelpers::PromptDialog::fitContent()
{
    const auto area = contentsRect();
    if (dismiss) {
        const auto margins = layout()->contentsMargins();
        const int required = primary->sizeHint().width()+dismiss->sizeHint().width()+buttons->spacing();
        buttons->setDirection(required<=area.width()-margins.left()-margins.right()
            ? QBoxLayout::LeftToRight : QBoxLayout::TopToBottom);
    }
    fitHeight();
}

QString PresentationHelpers::PromptDialog::text() const
{
    return bodyLabel->text();
}

bool PresentationHelpers::actionPrompt(QWidget *parent,const QString &title,const QString &body,
    const QString &primaryText,PromptDialog::Tone tone)
{
    PromptDialog dialog(parent,title,body,tone,primaryText,true);
    return dialog.exec()==QDialog::Accepted;
}

void PresentationHelpers::showMessage(QWidget *parent,const QString &title,const QString &body,PromptDialog::Tone tone)
{
    PromptDialog dialog(parent,title,body,tone);
    dialog.exec();
}

PresentationHelpers::UpdateProgressDialog::UpdateProgressDialog(QWidget *parent)
    : ContentDialog(parent), heading(new QLabel(tr("Downloading update"),this)),
      status(new QLabel(this)), progress(new QProgressBar(this))
{
    setWindowTitle(QApplication::applicationDisplayName());
    setAccessibleName(heading->text());
    setFixedWidth(qMin(472,screen()->availableGeometry().width()-32));
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(24,22,24,22);
    layout->setSpacing(8);
    heading->setObjectName("promptHeading");
    heading->setFocusPolicy(Qt::ClickFocus);
    heading->setFocus(Qt::OtherFocusReason);
    layout->addWidget(heading);
    description = new QLabel(tr("Close this window or press Esc to cancel the download."),this);
    description->setObjectName("promptBody");
    description->setWordWrap(true);
    layout->addWidget(description);

    progress->setObjectName("updateProgress");
    progress->setAccessibleName(heading->text());
    progress->setTextVisible(false);
    progress->setFixedHeight(8);
    status->setObjectName("updateProgressStatus");
    status->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    status->setText(tr("Preparing…"));
    status->setMinimumWidth(status->sizeHint().width());
    auto *row = new QHBoxLayout;
    row->setSpacing(12);
    row->addWidget(progress,1);
    row->addWidget(status);
    layout->addSpacing(8);
    layout->addLayout(row);

    setDownloadProgress(0);
    ensurePolished();
    fitHeight();
}

void PresentationHelpers::UpdateProgressDialog::setDownloadProgress(int percentage)
{
    progress->setValue(percentage);
    status->setText(progress->text());
}

void PresentationHelpers::UpdateProgressDialog::prepareToInstall()
{
    heading->setText(tr("Installing update"));
    description->setText(tr("JustConnect will restart when installation finishes."));
    setAccessibleName(heading->text());
    progress->setAccessibleName(heading->text());
    progress->setRange(0,0);
    status->setText(tr("Preparing…"));
    fitHeight();
}

void PresentationHelpers::UpdateProgressDialog::reject()
{
    if (progress->maximum()>0) QDialog::reject();
}

bool PresentationHelpers::setTreeRows(QTreeWidget *tree,const QList<QStringList> &rows)
{
    class ReportItem final : public QTreeWidgetItem {
    public:
        using QTreeWidgetItem::QTreeWidgetItem;
        QVariant data(int column,int role) const override {
            if (role!=Qt::ToolTipRole) return QTreeWidgetItem::data(column,role);
            const auto code=QTreeWidgetItem::data(column,Qt::AccessibleDescriptionRole).toString();
            return code.isEmpty() ? text(column) : text(column)+" · "+code;
        }
    };
    const QSignalBlocker blocker(tree);
    bool changed=tree->topLevelItemCount()!=rows.size();
    while (tree->topLevelItemCount()>rows.size()) delete tree->takeTopLevelItem(tree->topLevelItemCount()-1);
    const int columns=tree->columnCount();
    for (int i=0;i<rows.size();++i) {
        auto *row=tree->topLevelItem(i);
        if (!row) {
            new ReportItem(tree,rows[i]);
            continue;
        }
        for (int column=0;column<columns;++column) {
            const auto text=rows[i].value(column);
            if (row->text(column)==text) continue;
            row->setText(column,text);
            changed=true;
        }
    }
    return changed;
}

void PresentationHelpers::setButtonStyleFlag(QAbstractButton *button,const char *property,bool enabled)
{
    if (button->property(property)==QVariant(enabled)) return;
    button->setProperty(property,enabled);
    if (button->testAttribute(Qt::WA_WState_Polished)) {
        button->style()->unpolish(button);
        button->style()->polish(button);
        button->update();
    }
}

void PresentationHelpers::setSubmitText(QDialogButtonBox *buttons,const QString &text)
{
    auto *submit=buttons->button(QDialogButtonBox::Ok);
    submit->setText(text);
    for (auto *button : buttons->buttons())
        setButtonStyleFlag(button,"promptPrimary",button==submit);
}

void PresentationHelpers::setButtonIcon(QAbstractButton *button,const QString &path)
{
    // Qt's button label adds 4 px; reserve another 4 px while preserving an 18 px vector glyph at every scale.
    button->setIcon(QIcon(new ButtonIcon(path)));button->setIconSize(QSize(22,18));
}

std::function<void(const QString &)> PresentationHelpers::copyWithFeedback(QAbstractButton *button)
{
    constexpr int fadeMs = 140;
    constexpr int durationMs = 2 * fadeMs + 1000;
    const auto copy = button->icon();
    const QIcon check(new ButtonIcon(":/resource/check.svg"));
    auto *animation = new QVariantAnimation(button);
    animation->setDuration(durationMs);
    animation->setStartValue(0.0);
    animation->setKeyValueAt(double(fadeMs) / durationMs, 1.0);
    animation->setKeyValueAt(double(durationMs - fadeMs) / durationMs, 1.0);
    animation->setEndValue(0.0);

    const auto reduceMotion = [button] {
#if QT_VERSION >= QT_VERSION_CHECK(6, 12, 0)
        if (QApplication::styleHints()->accessibility()->motionPreference() == Qt::MotionPreference::ReducedMotion)
            return true;
#endif
        return button->style()->styleHint(QStyle::SH_Widget_Animation_Duration, nullptr, button) == 0;
    };
    QObject::connect(animation, &QVariantAnimation::valueChanged, button, [=](const QVariant &value) {
        const auto opacity = value.toReal();
        if (opacity == 0.0 || opacity == 1.0 || reduceMotion()) {
            button->setIcon(opacity == 1.0 ? check : copy);
            return;
        }
        const auto size = button->iconSize();
        const auto dpr = button->devicePixelRatioF();
        const auto outgoing = copy.pixmap(size, dpr);
        QPixmap frame(outgoing.size());
        frame.setDevicePixelRatio(dpr);
        frame.fill(Qt::transparent);
        QPainter painter(&frame);
        const auto blend = QEasingCurve(QEasingCurve::InOutQuad).valueForProgress(opacity);
        painter.setOpacity(1.0 - blend);
        painter.drawPixmap(0, 0, outgoing);
        painter.setCompositionMode(QPainter::CompositionMode_Plus);
        painter.setOpacity(blend);
        painter.drawPixmap(0, 0, check.pixmap(size, dpr));
        painter.end();
        button->setIcon(QIcon(frame));
    });
    return [=](const QString &value) {
        if (value.isEmpty()) return;
        auto *clipboard = QApplication::clipboard();
        clipboard->setText(value);
        if (clipboard->text() != value) {
            animation->stop();
            animation->setCurrentTime(0);
            return;
        }

        if (animation->state() != QAbstractAnimation::Running) animation->start();
        const int time = animation->currentTime();
        // Repeated copies extend the check, or reverse the return fade without a jump.
        if (reduceMotion()) animation->setCurrentTime(fadeMs);
        else if (time >= fadeMs) animation->setCurrentTime(qMin(fadeMs, durationMs - time));

        QAccessibleAnnouncementEvent announcement(button, QCoreApplication::translate("PresentationHelpers", "Copied to clipboard"));
        QAccessible::updateAccessibility(&announcement);
    };
}

QAction *PresentationHelpers::passwordVisibilityAction(QLineEdit *field)
{
    auto *action=field->findChild<QAction *>("visibilityAction",Qt::FindDirectChildrenOnly);
    if (!action) {
        action=field->addAction(QIcon(":/resource/eye.svg"),QLineEdit::TrailingPosition);
        action->setObjectName("visibilityAction");action->setCheckable(true);
        action->setShortcut(QKeySequence(QKeyCombination(Qt::ControlModifier|Qt::ShiftModifier,Qt::Key_H)));
        action->setShortcutContext(Qt::WidgetShortcut);
        QObject::connect(action,&QAction::toggled,field,[field](bool visible) {
            field->setEchoMode(visible ? QLineEdit::Normal : QLineEdit::Password);
            passwordVisibilityAction(field);
        });
    }
    const auto label=action->isChecked() ? QCoreApplication::translate("PresentationHelpers","Hide")
        : QCoreApplication::translate("PresentationHelpers","Show");
    action->setIcon(QIcon(action->isChecked()?":/resource/eye-off.svg":":/resource/eye.svg"));
    action->setText(label);
    action->setToolTip(label+" ("+action->shortcut().toString(QKeySequence::NativeText)+")");
    field->setAccessibleDescription(action->toolTip());
    return action;
}

void PresentationHelpers::activateWindow(QWidget *window)
{
    if (!window) return;
    if (window->isMinimized()) window->setWindowState(window->windowState() & ~Qt::WindowMinimized);
    window->show();window->raise();window->activateWindow();
}

void PresentationHelpers::showAboutDialog(QWidget *parent)
{
    ContentDialog dialog(parent);
    dialog.setObjectName("aboutDialog");
    dialog.setWindowTitle(QCoreApplication::translate("PresentationHelpers", "About"));
    auto *layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(32, 24, 32, 30);
    layout->setSpacing(4);

    auto *icon = new QLabel(&dialog);
    const QIcon artwork(":/resource/app-icon.svg");
    icon->setPixmap(artwork.pixmap(QSize(80, 80), dialog.devicePixelRatioF()));
    layout->addWidget(icon, 0, Qt::AlignHCenter);

    const auto line=[&](const char *id,const QString &text) {
        auto *label=new QLabel(text,&dialog);
        label->setObjectName(id);
        label->setTextFormat(Qt::PlainText);
        layout->addWidget(label,0,Qt::AlignHCenter);
        return label;
    };
    line("aboutAppName",QApplication::applicationDisplayName());
    auto *version=line("aboutVersion",QCoreApplication::translate("PresentationHelpers","Version %1")
        .arg(QApplication::applicationVersion()));
    version->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
#ifdef PROJ_RELEASE_DATE
    const auto releaseDate=QDate::fromString(QStringLiteral(PROJ_RELEASE_DATE),Qt::ISODate);
    if (releaseDate.isValid()) {
        const auto format=QCoreApplication::translate("PresentationHelpers","MMM d, yyyy");
        line("aboutReleaseDate",QCoreApplication::translate("PresentationHelpers","Released %1")
            .arg(QLocale().toString(releaseDate,format)))->setProperty("secondary",true);
    }
#endif
    layout->addSpacing(12);
    line("aboutCredit",QCoreApplication::translate("PresentationHelpers","Powered by %1")
        .arg(QStringLiteral("wtalioy")))->setProperty("secondary",true);

    dialog.ensurePolished();
    dialog.setFixedWidth(qMax(300,layout->sizeHint().width()));
    dialog.fitHeight();
    dialog.exec();
}

QString PresentationHelpers::platformOperationMessage(const PlatformOperationResult &result)
{
    using Status = PlatformOperationResult::Status;
    QString text;
    switch (result.status) {
    case Status::Success: text = QCoreApplication::translate("PresentationHelpers","Operation completed"); break;
    case Status::Failed: text = QCoreApplication::translate("PresentationHelpers","Operation failed"); break;
    case Status::Cancelled: text = QCoreApplication::translate("PresentationHelpers","Authorization cancelled"); break;
    case Status::PermissionDenied: text = QCoreApplication::translate("PresentationHelpers","Permission denied"); break;
    case Status::Unsupported: text = QCoreApplication::translate("PresentationHelpers","This operation is not supported by this system or desktop."); break;
    case Status::TimedOut: text = QCoreApplication::translate("PresentationHelpers","Operation timed out"); break;
    }
    if (result.mayHaveChanged && !result.succeeded()) text += QCoreApplication::translate("PresentationHelpers","\nSome system settings may have changed. Check them before retrying.");
    return text;
}

QString PresentationHelpers::maskedAccount(const QString &account)
{
    const auto text = account.simplified().toStdU32String();
    if (text.size() < 3) return QStringLiteral("•••");
    const auto visible = text.size() < 6 ? 1u : 2u;
    return QString::fromStdU32String(text.substr(0, visible) + U"•••" + text.substr(text.size() - visible));
}

QString PresentationHelpers::credentialOperationMessage(CredentialStatus status)
{
    switch(status) {
    case CredentialStatus::Success: return {};
    case CredentialStatus::NotFound: return QCoreApplication::translate("PresentationHelpers","You can enter credentials when connecting.");
    case CredentialStatus::Locked: return QCoreApplication::translate("PresentationHelpers","Secure storage is locked. Unlock it first.");
    case CredentialStatus::Unavailable: return QCoreApplication::translate("PresentationHelpers","Secure storage is unavailable. You can sign in manually.");
    case CredentialStatus::PermissionDenied: return QCoreApplication::translate("PresentationHelpers","Secure storage permission was denied. Check authorization.");
    case CredentialStatus::Cancelled: return QCoreApplication::translate("PresentationHelpers","The connection settings or credentials changed. Reopen settings or retry.");
    case CredentialStatus::Limit: return QCoreApplication::translate("PresentationHelpers","These credentials exceed secure storage limits. You can enter them when connecting.");
    case CredentialStatus::InvalidArgument: return QCoreApplication::translate("PresentationHelpers","Legacy credential format or account identity could not be confirmed. Original data is preserved. Add a new connection to sign in manually.");
    case CredentialStatus::Conflict: return QCoreApplication::translate("PresentationHelpers","Legacy data conflicts with secure storage. Original data is preserved. Sign in manually before clearing the old credentials or cache.");
    case CredentialStatus::Failed: return QCoreApplication::translate("PresentationHelpers","The secure storage or connection settings operation did not complete. Check it and retry.");
    }
    return {};
}
