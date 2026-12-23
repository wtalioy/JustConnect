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
    layout->setSpacing(12);

    behaviorGroup=new QGroupBox(this);
    layout->addWidget(behaviorGroup);
    auto *form=new QFormLayout(behaviorGroup);
    form->setSizeConstraint(QLayout::SetMinimumSize);
    form->setContentsMargins(0,0,0,0);
    form->setVerticalSpacing(8);
    form->setFormAlignment(Qt::AlignLeft|Qt::AlignTop);
    form->setLabelAlignment(Qt::AlignLeft|Qt::AlignVCenter);
    form->setFieldGrowthPolicy(QFormLayout::FieldsStayAtSizeHint);
    const auto choice=[this,form](const char *name, QLabel *&label) {
        auto *combo=new QComboBox(behaviorGroup);
        combo->setObjectName(name);
        combo->setSizeAdjustPolicy(QComboBox::AdjustToContents);
        label=new QLabel(behaviorGroup);
        label->setBuddy(combo);
        form->addRow(label,combo);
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
    auto *clash=new QVBoxLayout(clashGroup);
    clash->setContentsMargins(0,0,0,0);
    controller=new QPushButton(clashGroup);
    controller->setObjectName("controllerSettingsButton");
    controller->setAutoDefault(false);
    PresentationHelpers::setButtonIcon(controller,":/resource/controller.svg");
    clash->addWidget(controller,0,Qt::AlignLeft);
    hint=new QLabel(this);
    hint->setWordWrap(true);
    hint->setProperty("secondary",true);
    layout->addWidget(hint);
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
    const auto mode=automatic ? tr("Automatic discovery") : tr("Saved address");
    controller->setToolTip(mode);
    controller->setAccessibleDescription(mode);
}
void ApplicationPreferencesWidget::retranslate() {
    behaviorGroup->setTitle(tr("Behavior"));startupGroup->setTitle(tr("Startup"));clashGroup->setTitle(tr("Clash coexistence"));
    languageLabel->setText(tr("Language"));behaviorLabel->setText(tr("When closing the window"));
    const QSignalBlocker blocker(behavior);
    behavior->setItemText(0,tr("Keep running in the system tray"));behavior->setItemText(1,tr("Disconnect and exit"));
    behaviorGroup->ensurePolished();
    PresentationHelpers::alignFormLabels(behaviorGroup);
    fullChoiceWidth=behavior->sizeHint().width();
    fitChoices();
    autoStart->setText(tr("Launch at sign-in"));silentStart->setText(tr("Start in the background"));
    checkUpdates->setText(tr("Check for updates at startup"));
    const SavedConnectionStore preferences;
    QString explanation=tr("Changes save automatically.");
    if (!SavedConnectionStore::supportsLanguage(preferences.language()))
        explanation+='\n'+tr("The saved language is invalid. English is being used.");
    else if (!QSystemTrayIcon::isSystemTrayAvailable())
        explanation+='\n'+tr("Without a system tray, closing the window exits JustConnect.");
    hint->setText(explanation);
    showInstance(preferences.controllerAddress().isEmpty());
    controller->setText(tr("Choose instance…"));
    if (!error->isHidden()) error->setText(errorText ? tr(errorText) : PresentationHelpers::platformOperationMessage(operationError));
}
void ApplicationPreferencesWidget::fitChoices() {
    const int available=contentsRect().marginsRemoved(layout()->contentsMargins()).width();
    const auto text=available<fullChoiceWidth ? tr("Keep in system tray") : tr("Keep running in the system tray");
    if (behavior->itemText(0)!=text) behavior->setItemText(0,text);
    // QComboBox can keep the previous translation's minimum size after a language switch.
    behavior->setMaximumWidth(behavior->sizeHint().width());
    const bool stacked=available<languageLabel->minimumWidth()+qMax(language->sizeHint().width(),behavior->sizeHint().width());
    auto *form=qobject_cast<QFormLayout *>(behaviorGroup->layout());
    const auto policy=stacked ? QFormLayout::WrapAllRows : QFormLayout::WrapLongRows;
    if (form->rowWrapPolicy()==policy) return;
    form->setRowWrapPolicy(policy);
    // Settle the form and the sections below it before the window can paint.
    form->activate();
    layout()->activate();
}
void ApplicationPreferencesWidget::resizeEvent(QResizeEvent *event) {
    QWidget::resizeEvent(event);
    fitChoices();
}
void ApplicationPreferencesWidget::changeEvent(QEvent *event) {
    QWidget::changeEvent(event);
    if (event->type()==QEvent::LanguageChange) retranslate();
}
