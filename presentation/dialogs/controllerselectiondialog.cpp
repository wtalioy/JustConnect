#include "controllerselectiondialog.h"
#include "infrastructure/coreengine/embeddedcoreengine.h"
#include "presentation/widgets/localizedwidget.h"
#include <QComboBox>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QScreen>
#include <QSignalBlocker>
#include <QVBoxLayout>

ControllerSelectionDialog::ControllerSelectionDialog(QWidget *parent,bool settings)
    : ContentDialog(parent),settings(settings)
{
    setObjectName("controllerSelectionDialog");
    setWindowModality(Qt::WindowModal);
    setFixedWidth(qMin(520,screen()->availableGeometry().width()-32));
    auto *layout=new QVBoxLayout(this);
    layout->setContentsMargins(24,24,24,24);
    layout->setSpacing(8);

    choices=new QComboBox(this);
    choices->setObjectName("controllerChoices");
    choices->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    label=new QLabel(this);
    label->setBuddy(choices);
    layout->addWidget(label);
    retry=new QPushButton(this);
    retry->setObjectName("refreshControllersButton");
    retry->setAutoDefault(false);
    PresentationHelpers::setButtonIcon(retry,":/resource/refresh.svg");
    auto *selector=new QHBoxLayout;
    selector->addWidget(choices,1);
    selector->addWidget(retry);
    layout->addLayout(selector);
    hint=new QLabel(this);
    hint->setWordWrap(true);
    hint->setProperty("secondary",true);
    layout->addWidget(hint);

    address=new QLineEdit(this);
    address->setObjectName("controllerAddress");
    addressLabel=new QLabel(this);
    addressLabel->setBuddy(address);
    layout->addWidget(addressLabel);
    layout->addWidget(address);
    error=new QLabel(this);
    error->setObjectName("controllerError");
    error->setWordWrap(true);
    error->setProperty("warning",true);
    layout->addWidget(error);

    auto *buttons=new LocalizedButtonBox(QDialogButtonBox::Ok|QDialogButtonBox::Cancel,this);
    buttons->setTranslation([buttons,settings] {
        PresentationHelpers::setSubmitText(buttons,settings ? tr("Save") : tr("Use controller"));
    });
    submit=buttons->button(QDialogButtonBox::Ok);
    layout->addSpacing(12);
    layout->addWidget(buttons);
    connect(buttons,&QDialogButtonBox::rejected,this,&QDialog::reject);
    connect(buttons,&QDialogButtonBox::accepted,this,[this] {
        if (!submit->isEnabled()) return;
        const auto value=manual() ? address->text().trimmed() : choices->currentData().toString();
        if (!EmbeddedCoreEngine::validControllerAddress(value)) {
            submit->setEnabled(false);
            showError(QT_TR_NOOP("Enter a local address without credentials, a query or a fragment."));
            if (manual()) address->setFocus();
            return;
        }
        emit selected(value);
    });
    connect(choices,&QComboBox::currentIndexChanged,this,[this] {
        updateForm();
        showError(nullptr);
    });
    connect(address,&QLineEdit::textChanged,this,[this] {
        if (problem) showError(nullptr);
        updateSubmit();
    });
    connect(retry,&QPushButton::clicked,this,[this] {
        retry->setEnabled(false);
        choices->setEnabled(false);
        submit->setEnabled(false);
        problem=nullptr;
        translate();
        emit refreshRequested();
    });
}

bool ControllerSelectionDialog::manual() const
{
    return choices->count()>0 && choices->currentIndex()==choices->count()-1;
}

void ControllerSelectionDialog::showControllers(const QJsonArray &candidates,bool success,const QString &saved)
{
    const bool first=choices->count()==0;
    const bool keepDraft=manual();
    const auto current=first ? saved : choices->currentData().toString();
    const QSignalBlocker blocker(choices);
    choices->clear();
    choices->addItem(QString(),QString());
    for (const auto &value:candidates) {
        const auto item=value.toObject();
        const auto endpoint=item["endpoint"].toString();
        const auto caption=QStringLiteral("%1 · PID %2 · %3").arg(item["name"].toString(),QString::number(item["pid"].toInt()),endpoint);
        choices->addItem(caption,endpoint);
        choices->setItemData(choices->count()-1,caption,Qt::ToolTipRole);
    }
    const int manualIndex=choices->count();
    choices->addItem(QString());
    int index=choices->findData(current);
    if (first && index<0) {
        address->setText(current);
        index=manualIndex;
    } else if (keepDraft) index=manualIndex;
    else if (first && !settings && current.isEmpty() && candidates.size()>1) index=1;
    choices->setCurrentIndex(index);
    available=success;
    automaticAllowed=settings || (available && candidates.size()<2);
    choices->setEnabled(true);
    retry->setEnabled(true);
    updateForm();
    translate();
    show();
}

void ControllerSelectionDialog::changeEvent(QEvent *event)
{
    ContentDialog::changeEvent(event);
    if (event->type()==QEvent::LanguageChange) translate();
}

void ControllerSelectionDialog::translate()
{
    setWindowTitle(tr("Clash coexistence"));
    label->setText(tr("Controller"));
    choices->setPlaceholderText(tr("Select a controller"));
    choices->setItemText(0,tr("Automatically discover"));
    choices->setItemText(choices->count()-1,tr("Enter local address…"));
    retry->setText(tr("Refresh"));
    retry->setAccessibleName(tr("Refresh controllers"));
    addressLabel->setText(tr("Local address"));
    address->setPlaceholderText(tr("A loopback HTTP(S), unix:// or pipe:// address"));
    if (!retry->isEnabled()) hint->setText(tr("Looking for local controllers…"));
    else if (!available) hint->setText(tr("Automatic discovery is unavailable. Retry or enter a local controller address."));
    else hint->setText(settings ? tr("Changes apply to the next connection.") : tr("Select an instance or enter its local address."));
    showError(problem);
}

void ControllerSelectionDialog::updateForm()
{
    const bool editing=manual();
    address->setVisible(editing);
    addressLabel->setVisible(editing);
    choices->setToolTip(choices->currentData(Qt::ToolTipRole).toString());
    updateSubmit();
}

void ControllerSelectionDialog::updateSubmit()
{
    const auto index=choices->currentIndex();
    submit->setEnabled(retry->isEnabled() && (index>0 || (index==0 && automaticAllowed))
        && (!manual() || !address->text().trimmed().isEmpty()));
}

void ControllerSelectionDialog::showError(const char *message)
{
    problem=message;
    error->setText(problem ? tr(problem) : QString());
    error->setVisible(problem);
    address->setAccessibleDescription(error->text());
    choices->setAccessibleDescription(!manual() && problem ? error->text() : hint->text());
    fitHeight();
}

void ControllerSelectionDialog::saveFailed()
{
    showError(QT_TR_NOOP("The preference could not be saved. Your previous choice is unchanged."));
}
