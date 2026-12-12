#include "applicationpreferenceswidget.h"
#include "presentation/i18n/applicationlanguage.h"
#include "presentation/coordinators/controllerselectioncoordinator.h"
#include "presentation/presentationhelpers.h"
#include "infrastructure/settings/savedconnectionstore.h"
#include "infrastructure/autostart/autostart.h"
#include "presentation/widgets/alignedcheckbox.h"
#include <QComboBox>
#include <QEvent>
#include <QDebug>
#include <QFormLayout>
#include <QGroupBox>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSystemTrayIcon>
#include <QVBoxLayout>
#include <QtConcurrentRun>

ApplicationPreferencesWidget::ApplicationPreferencesWidget(QWidget *parent) : QWidget(parent) {
    const SavedConnectionStore preferences;
    auto *layout=new QVBoxLayout(this);
    layout->setContentsMargins(0,0,0,0);
    layout->setSpacing(22);

    behaviorGroup=new QGroupBox(this);
    layout->addWidget(behaviorGroup);
    auto *form=new QFormLayout(behaviorGroup);
    form->setContentsMargins(0,0,0,0);
    form->setHorizontalSpacing(0);
    form->setVerticalSpacing(8);
    form->setLabelAlignment(Qt::AlignLeft|Qt::AlignVCenter);
    form->setRowWrapPolicy(QFormLayout::WrapLongRows);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    const auto choice=[this,form](const char *name, QLabel *&label) {
        auto *combo=new QComboBox(behaviorGroup);
        combo->setObjectName(name);
        combo->setSizeAdjustPolicy(QComboBox::AdjustToContents);
        label=new QLabel(behaviorGroup);
        // WrapLongRows counts the label width but omits horizontal form spacing.
        label->setContentsMargins(0,0,12,0);
        label->setBuddy(combo);
        label->setSizePolicy(QSizePolicy::Preferred,QSizePolicy::Expanding);
        form->addRow(label,combo);
        form->setAlignment(combo,Qt::AlignRight);
        return combo;
    };
    language=choice("languageComboBox",languageLabel);
    language->addItem("English","en");
    language->addItem(QString::fromUtf8("简体中文"),"zh_CN");
    language->setCurrentIndex(language->findData(ApplicationLanguage::instance().current()));
    behavior=choice("closeBehaviorComboBox",behaviorLabel);
    behavior->addItem(QString(),true);
    behavior->addItem(QString(),false);
    behavior->setCurrentIndex(preferences.closeToTray()?0:1);
    hint=new QLabel(behaviorGroup);
    hint->setWordWrap(true);
    hint->setProperty("secondary",true);
    form->addRow(hint);

    startupGroup=new QGroupBox(this);
    layout->addWidget(startupGroup);
    auto *startup=new QVBoxLayout(startupGroup);
    startup->setContentsMargins(0,0,0,0);
    startup->setSpacing(4);
    const auto option=[this,startup](const char *name,bool enabled) {
        auto *box=new AlignedCheckBox(startupGroup);
        box->setObjectName(name);
        box->setChecked(enabled);
        startup->addWidget(box);
        return box;
    };
    autoStart=option("autoStartCheckBox",preferences.autoStartEnabled());
    silentStart=option("silentStartCheckBox",preferences.silentStartEnabled());
    checkUpdates=option("checkUpdateAfterStartCheckBox",preferences.checkUpdatesAtStartup());

    clashGroup=new QGroupBox(this);
    layout->addWidget(clashGroup);
    auto *clash=new QHBoxLayout(clashGroup);
    clash->setContentsMargins(0,0,0,0);
    instance=new QLabel(clashGroup);
    instance->setWordWrap(true);
    clash->addWidget(instance,1);
    controller=new QPushButton(clashGroup);
    controller->setObjectName("controllerSettingsButton");
    controller->setAutoDefault(false);
    PresentationHelpers::setButtonIcon(controller,":/resource/controller.svg");
    instance->setBuddy(controller);
    clash->addWidget(controller);
    auto *selection=new ControllerSelectionCoordinator(this,this);
    connect(controller,&QPushButton::clicked,this,[this,selection] {
        controller->setEnabled(false);
        selection->choose([this](std::optional<QString> address) {
            controller->setEnabled(true);
            if (address) showInstance(address->isEmpty());
        },true);
    });
    error=new QLabel(this);error->setObjectName("preferenceError");error->setWordWrap(true);error->setProperty("warning",true);error->hide();layout->addWidget(error);
    layout->addStretch();
    connect(language,&QComboBox::currentIndexChanged,this,&ApplicationPreferencesWidget::savePreferences);
    connect(behavior,&QComboBox::currentIndexChanged,this,&ApplicationPreferencesWidget::savePreferences);
    for (auto *choice:{silentStart,checkUpdates}) {
        connect(choice,&QCheckBox::toggled,this,[this,choice](bool enabled) {
            const SavedConnectionStore preferences;
            const bool saved=choice==silentStart ? preferences.setSilentStartEnabled(enabled) : preferences.setCheckUpdatesAtStartup(enabled);
            showSaveResult(saved);
            if (saved) return;
            const QSignalBlocker blocker(choice);
            choice->setChecked(!enabled);
        });
    }
    connect(autoStart, &QCheckBox::toggled, this, [this](bool enabled) {
        if (isSavingStartup()) return;
        errorText=nullptr;
        error->hide();
        pendingAutoStart = enabled;
        autoStart->setEnabled(false);
        emit startupSaveStarted();
        startupOperation.setFuture(QtConcurrent::run([enabled] { return AutoStart::setEnabled(enabled); }));
    });
    connect(&startupOperation, &QFutureWatcher<PlatformOperationResult>::finished, this, [this] {
        const auto result = startupOperation.result();
        SavedConnectionStore preferences;
        if (!result.succeeded() || !preferences.setAutoStartEnabled(*pendingAutoStart)) {
            const QSignalBlocker blocker(autoStart);
            autoStart->setChecked(preferences.autoStartEnabled());
            operationError = result;
            if (!result.detail.isEmpty()) qWarning().noquote() << "Startup preference:" << result.detail;
            errorText = result.succeeded()
                ? QT_TR_NOOP("Startup registration changed, but its preference could not be saved. Check it before retrying.")
                : nullptr;
            error->setText(errorText ? tr(errorText) : PresentationHelpers::platformOperationMessage(result));
            error->show();
        }
        pendingAutoStart.reset();
        autoStart->setEnabled(true);
        emit startupSaveFinished();
    });
    retranslate();
}
void ApplicationPreferencesWidget::savePreferences() {
    const bool saved=ApplicationLanguage::instance().savePreferences(language->currentData().toString(),behavior->currentData().toBool());
    showSaveResult(saved);
    if (saved) return;
    const QSignalBlocker languageBlocker(language),behaviorBlocker(behavior);
    language->setCurrentIndex(language->findData(ApplicationLanguage::instance().current()));
    behavior->setCurrentIndex(SavedConnectionStore().closeToTray()?0:1);
}

void ApplicationPreferencesWidget::showSaveResult(bool saved) {
    errorText=saved ? nullptr : QT_TR_NOOP("Could not save preferences. Your previous settings are unchanged.");
    if (errorText) error->setText(tr(errorText));
    error->setVisible(!saved);
}
void ApplicationPreferencesWidget::showInstance(bool automatic) {
    instance->setText(automatic ? tr("Automatic discovery") : tr("Saved address"));
}
void ApplicationPreferencesWidget::retranslate() {
    behaviorGroup->setTitle(tr("General"));startupGroup->setTitle(tr("Startup"));clashGroup->setTitle(tr("Clash coexistence"));
    languageLabel->setText(tr("Language"));behaviorLabel->setText(tr("When closing"));
    const QSignalBlocker blocker(behavior);
    behavior->setItemText(0,tr("Keep in system tray"));behavior->setItemText(1,tr("Disconnect and exit"));
    behaviorGroup->ensurePolished();
    for (auto *label:{languageLabel,behaviorLabel}) label->setMinimumWidth(0);
    const int labelWidth=qMax(languageLabel->sizeHint().width(),behaviorLabel->sizeHint().width());
    for (auto *label:{languageLabel,behaviorLabel}) label->setMinimumWidth(labelWidth);
    const auto width=qMax(language->sizeHint().width(),behavior->sizeHint().width());
    language->setFixedWidth(width);
    behavior->setFixedWidth(width);
    autoStart->setText(tr("Launch at sign-in"));silentStart->setText(tr("Start in the background"));
    checkUpdates->setText(tr("Check for updates at startup"));
    const SavedConnectionStore preferences;
    QString explanation;
    if (!SavedConnectionStore::supportsLanguage(preferences.language()))
        explanation=tr("The saved language is invalid. English is being used.");
    else if (!QSystemTrayIcon::isSystemTrayAvailable())
        explanation=tr("Without a system tray, closing the window exits JustConnect.");
    hint->setText(explanation);
    hint->setVisible(!explanation.isEmpty());
    showInstance(preferences.controllerAddress().isEmpty());
    controller->setText(tr("Choose instance…"));
    if (!error->isHidden()) error->setText(errorText ? tr(errorText) : PresentationHelpers::platformOperationMessage(operationError));
}
void ApplicationPreferencesWidget::changeEvent(QEvent *event) {
    QWidget::changeEvent(event);
    if (event->type()==QEvent::LanguageChange) retranslate();
}
