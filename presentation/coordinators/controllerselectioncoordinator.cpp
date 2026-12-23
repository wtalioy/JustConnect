#include "controllerselectioncoordinator.h"
#include "presentation/dialogs/controllerselectiondialog.h"
#include <QtConcurrent>

ControllerSelectionCoordinator::ControllerSelectionCoordinator(QWidget *window,QObject *parent,
    const QString &storageRoot,Reader reader)
    :QObject(parent),window(window),preferences(storageRoot),reader(reader?std::move(reader):EmbeddedCoreEngine::discoverControllers)
{
    connect(&watcher,&QFutureWatcher<EmbeddedCoreEngine::ControllerDiscovery>::finished,this,[this] {
        if (!completion) return;
        if (reading!=request) { read();return; }
        const auto result=watcher.result();
        const bool available=result.status==CoreEngine::RequestStatus::Success;
        const auto saved=preferences.controllerAddress();
        if (!dialog && !settings && available && result.candidates.size()<2 && saved.isEmpty()) {
            finish(QString());
            return;
        }
        if (!dialog) openDialog();
        dialog->showControllers(result.candidates,available,saved);
    });
}
ControllerSelectionCoordinator::~ControllerSelectionCoordinator()
{
    completion={};++request;closeDialog();
}
void ControllerSelectionCoordinator::choose(Completion next,bool showSettings)
{
    cancel();completion=std::move(next);settings=showSettings;
    const auto current=preferences.controllerAddress();
    if (!settings && !current.isEmpty() && EmbeddedCoreEngine::validControllerAddress(current)) { finish(current);return; }
    if (!watcher.isRunning()) read();
}
void ControllerSelectionCoordinator::cancel()
{
    ++request;finish(std::nullopt);
}
void ControllerSelectionCoordinator::closeDialog()
{
    if (!dialog) return;
    dialog->disconnect(this);
    dialog->hide();
    dialog->deleteLater();
    dialog=nullptr;
}
void ControllerSelectionCoordinator::finish(std::optional<QString> address)
{
    auto callback=std::move(completion);completion={};closeDialog();
    if (callback) callback(std::move(address));
}
void ControllerSelectionCoordinator::read()
{
    reading=request;watcher.setFuture(QtConcurrent::run(reader));
}
void ControllerSelectionCoordinator::openDialog()
{
    dialog=new ControllerSelectionDialog(window,settings);
    connect(dialog,&QDialog::rejected,this,&ControllerSelectionCoordinator::cancel);
    connect(dialog,&ControllerSelectionDialog::refreshRequested,this,&ControllerSelectionCoordinator::read);
    connect(dialog,&ControllerSelectionDialog::selected,this,[this](const QString &address) {
        if (address!=preferences.controllerAddress() && !preferences.setControllerAddress(address)) {
            dialog->saveFailed();
            return;
        }
        finish(address);
    });
}
