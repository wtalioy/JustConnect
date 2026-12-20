#include "infrastructure/networkhelper/windows/networkhelperclient.h"
#include "infrastructure/networkhelper/windows/networkownership.h"
#include "infrastructure/networkhelper/windows/control.h"
#include "infrastructure/packetpipe/windows/stream.h"
#include "infrastructure/process/windows/identity.h"
#include "windowsnetworkcontract.h"
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QDebug>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPointer>
#include <QWinEventNotifier>
#include <QtConcurrent>
#include <objbase.h>
#include <mutex>
#include <system_error>
#include <climits>
#include <utility>

namespace {
using Result=PlatformOperationResult;
using Status=Result::Status;
QString text(const QUuid &id){return id.toString(QUuid::WithBraces).toUpper();}
GUID guid(const QUuid &id){GUID value{};const auto name=text(id);if(id.isNull() || FAILED(CLSIDFromString(reinterpret_cast<LPCOLESTR>(name.utf16()),&value)))throw std::runtime_error("Invalid control session");return value;}
Result failure(DWORD error){
    const auto status=error==ERROR_CANCELLED || error==ERROR_OPERATION_ABORTED?Status::Cancelled:error==ERROR_ACCESS_DENIED?Status::PermissionDenied:
        error==ERROR_NOT_SUPPORTED?Status::Unsupported:error==ERROR_TIMEOUT?Status::TimedOut:Status::Failed;
    return {status,QStringLiteral("Windows network permission operation failed (%1).").arg(error)};
}
const char *name(WindowsNetworkHelperClient::Operation operation){
    switch(operation){case WindowsNetworkHelperClient::Operation::Inspect:return "inspect";case WindowsNetworkHelperClient::Operation::Recover:return "recover";
        case WindowsNetworkHelperClient::Operation::Acknowledge:return "acknowledge";case WindowsNetworkHelperClient::Operation::Close:return "close";
        case WindowsNetworkHelperClient::Operation::Apply:return "apply";case WindowsNetworkHelperClient::Operation::Extend:
        case WindowsNetworkHelperClient::Operation::Routes:return "routes";case WindowsNetworkHelperClient::Operation::Quiesce:return "quiesce";case WindowsNetworkHelperClient::Operation::Restore:return "restore";case WindowsNetworkHelperClient::Operation::Park:return "park";case WindowsNetworkHelperClient::Operation::Release:return "release";}
    return "";
}
}

struct WindowsNetworkHelperClient::Native {
    HANDLE server=nullptr,cancelled=nullptr;
    std::mutex mutex;
    std::shared_ptr<WindowsPacketPipe> pipe;
    std::shared_ptr<WindowsPacketPipe> packets;
    explicit Native(HANDLE approved):server(approved){cancelled=CreateEventW(nullptr,TRUE,FALSE,nullptr);if(!cancelled){const auto error=GetLastError();CloseHandle(server);throw std::system_error(error,std::system_category());}}
    ~Native(){stop();CloseHandle(cancelled);CloseHandle(server);}
    void stop(){SetEvent(cancelled);std::shared_ptr<WindowsPacketPipe> connection,data;{std::lock_guard<std::mutex> guard(mutex);connection=pipe;data=packets;}if(connection)connection->close();if(data)data->close();}
    void connectPackets(const QUuid &session){
        auto connected=WindowsPacketPipe::connect(windowsPacketPipeName(guid(session)),server,WindowsNetworkContract::ControlTimeoutMs,cancelled);
        std::lock_guard<std::mutex> guard(mutex);
        if(WaitForSingleObject(cancelled,0)!=WAIT_TIMEOUT)throw std::system_error(ERROR_OPERATION_ABORTED,std::system_category());
        packets=std::move(connected);
    }
    void closePackets(){std::shared_ptr<WindowsPacketPipe> data;{std::lock_guard<std::mutex> guard(mutex);data=std::exchange(packets,{});}if(data)data->close();}
    std::shared_ptr<WindowsPacketPipe> connection(const QUuid &session){
        {std::lock_guard<std::mutex> guard(mutex);if(pipe)return pipe;}
        auto connected=WindowsPacketPipe::connect(windowsControlPipeName(guid(session)),server,WindowsNetworkContract::ControlTimeoutMs,cancelled);
        std::lock_guard<std::mutex> guard(mutex);
        if(WaitForSingleObject(cancelled,0)!=WAIT_TIMEOUT)throw std::system_error(ERROR_OPERATION_ABORTED,std::system_category());
        pipe=std::move(connected);return pipe;
    }
};

WindowsNetworkHelperClient::WindowsNetworkHelperClient(QObject *parent,AuthorizationProvider authorize)
    :QObject(parent),authorization(std::move(authorize))
{
    connect(&launcher,&QProcess::readyReadStandardOutput,this,[this]{
        launchOutput+=launcher.readAllStandardOutput();
        if(launchOutput.size()>WindowsNetworkContract::MaxMessageBytes){
            qWarning("windows_helper authorize oversized_reply bytes=%lld",qint64(launchOutput.size()));
            launcher.kill();complete({Status::Failed,"Invalid Windows authorization reply."});
        }
    });
    connect(&launcher,qOverload<int,QProcess::ExitStatus>(&QProcess::finished),this,[this]{launcherFinished();});
    connect(&launcher,&QProcess::errorOccurred,this,[this](QProcess::ProcessError error){
        if(error!=QProcess::FailedToStart)return;
        if(current==State::Cancelling){launcherFinished();return;}
        if(current==State::Authorizing){
            qWarning("windows_helper authorize start_failed process_error=%d",int(error));
            complete({Status::Unsupported,"Windows network helper is unavailable."});
        }
    });
    connect(&worker,&QFutureWatcher<Reply>::finished,this,[this]{
        if(current==State::Cancelling){stopMonitoring();native.reset();owners={};device={};configuration={};complete({Status::Cancelled,"Network permission operation cancelled.",true});return;}
        const auto reply=worker.result();owners=reply.owners;device=reply.device;
        if(reply.result.succeeded() && (operation==Operation::Apply || operation==Operation::Extend || operation==Operation::Routes))configuration=reply.configuration;
        if(reply.result.succeeded() && operation==Operation::Quiesce)quiet=true;
        if(operation==Operation::Apply || operation==Operation::Restore || operation==Operation::Park || operation==Operation::Close || !reply.result.succeeded())quiet=false;
        if(operation==Operation::Restore || operation==Operation::Park || operation==Operation::Close || !reply.result.succeeded())configuration={};
        if(!reply.result.succeeded() || operation==Operation::Close){stopMonitoring();native.reset();}
        complete(reply.result);
    });
}
WindowsNetworkHelperClient::~WindowsNetworkHelperClient(){
    disconnect(this,nullptr,nullptr,nullptr);
    disconnect(&launcher,nullptr,this,nullptr);disconnect(&worker,nullptr,this,nullptr);
    if(native && current==State::Idle && !worker.isRunning()){
        current=State::Ready;request(Operation::Close);
    }
    stopMonitoring();
    if(native && current!=State::Closing)native->stop();
    if(launcher.state()!=QProcess::NotRunning){launcher.kill();launcher.waitForFinished(1000);}
    worker.waitForFinished();native.reset();
}
void WindowsNetworkHelperClient::setState(State state){if(current!=state){current=state;emit stateChanged(state);}}
void WindowsNetworkHelperClient::complete(Result result){
    const auto state=native && result.succeeded()?(device.isEmpty()?State::Ready:quiet?State::Quiesced:State::Active):State::Idle;
    setState(state);
    emit finished(operation,result);
}
void WindowsNetworkHelperClient::inspect(const QUuid &id){
    if(!id.isNull() && native && (current==State::Idle || current==State::Ready || current==State::Active || current==State::Quiesced)){
        // The approval/control lease is bound to this GUI process, independently of connection attempts.
        if(current==State::Idle)setState(State::Ready);
        request(Operation::Inspect);return;
    }
    if(current!=State::Idle || id.isNull()){emit finished(Operation::Inspect,{Status::Failed,"Previous network permission operation is still active."});return;}
    session=id;owners={};operation=Operation::Inspect;launchOutput.clear();setState(State::Authorizing);const auto generation=++serial;
    if(authorization){
        QPointer<WindowsNetworkHelperClient> guarded(this);
        authorization(id,[guarded,generation](HANDLE server,DWORD error){if(guarded)guarded->authorized(generation,server,error);else if(server)CloseHandle(server);});
        return;
    }
    try{
        WindowsProcess caller(GetCurrentProcessId());
        launcher.start(QDir(QCoreApplication::applicationDirPath()).filePath(QString::fromWCharArray(WindowsNetworkContract::Executable)),
            {"--authorize",QString::number(caller.identity().pid),QString::number(caller.identity().created),text(session)});
    }catch(const std::system_error &error){complete(failure(error.code().value()));}
}
void WindowsNetworkHelperClient::launcherFinished(){
    if(current==State::Cancelling){native.reset();owners={};complete({Status::Cancelled,"Network permission operation cancelled."});return;}
    if(current!=State::Authorizing)return;
    launchOutput+=launcher.readAllStandardOutput();
    QJsonParseError parse;
    const auto object=QJsonDocument::fromJson(launchOutput,&parse).object();
    bool validHandle=false;
    const auto value=object["handle"].toString().toULongLong(&validHandle);
    if(launchOutput.size()>WindowsNetworkContract::MaxMessageBytes || object.size()!=4 || object["version"].toInteger(-1)!=WindowsNetworkContract::Protocol || object["session"].toString()!=text(session)
        || !validHandle || QString::number(value)!=object["handle"].toString() || !object["error"].isDouble()){
        qWarning("windows_helper authorize invalid_reply exit_code=%d exit_status=%d bytes=%lld parse_error=%d offset=%d",
            launcher.exitCode(),int(launcher.exitStatus()),qint64(launchOutput.size()),int(parse.error),parse.offset);
        complete({Status::Failed,"Invalid Windows authorization reply."});return;
    }
    const auto error=object["error"].toInteger(ERROR_INVALID_DATA);
    if(error<INT_MIN || error>MAXDWORD || launcher.exitStatus()!=QProcess::NormalExit || launcher.exitCode()!=(error?1:0)){
        qWarning("windows_helper authorize invalid_result exit_code=%d exit_status=%d",launcher.exitCode(),int(launcher.exitStatus()));
        complete({Status::Failed,"Invalid Windows authorization result."});return;
    }
    authorized(serial,reinterpret_cast<HANDLE>(static_cast<quintptr>(value)),static_cast<DWORD>(error));
}
void WindowsNetworkHelperClient::authorized(quint64 generation,HANDLE server,DWORD error){
    if(generation!=serial || current!=State::Authorizing){if(server)CloseHandle(server);return;}
    if(error || !server){if(server)CloseHandle(server);complete(failure(error?error:ERROR_INVALID_HANDLE));return;}
    try{
        native=std::make_shared<Native>(server);
        monitor=new QWinEventNotifier(server,this);
        connect(monitor,&QWinEventNotifier::activated,this,[this,generation](HANDLE){
            if(generation!=serial || !native || current==State::Closing || current==State::Cancelling)return;
            DWORD code;
            if(GetExitCodeProcess(native->server,&code))qWarning("windows_helper unexpected_exit code=%lu",code);
            else {const auto error=GetLastError();qWarning("windows_helper read_exit_code win32=%lu",error);}
            stopMonitoring();native->stop();
            if(!worker.isRunning()){native.reset();device={};configuration={};setState(State::Idle);}
            emit ownershipLost({Status::Failed,"Windows network helper exited before cleanup was confirmed.",true});
        });
        request(Operation::Inspect);
    }
    catch(const std::system_error &error){complete(failure(error.code().value()));}
}
void WindowsNetworkHelperClient::request(Operation next,const QUuid &owner,const QJsonObject &payload){
    if(!native || worker.isRunning() || (current!=State::Ready && current!=State::Authorizing && current!=State::Active && current!=State::Quiesced)){
        emit finished(next,{Status::Failed,"Windows network control is not ready."});return;
    }
    if((next==Operation::Recover || next==Operation::Acknowledge) && owner.isNull()){
        emit finished(next,{Status::Failed,"Invalid network ownership identity."});return;
    }
    operation=next;
    if(next==Operation::Close)stopMonitoring();
    setState(next==Operation::Inspect?State::Inspecting:next==Operation::Apply?State::Applying:next==Operation::Extend?State::Extending:
        next==Operation::Routes?State::Reconciling:next==Operation::Quiesce?State::Quiescing:(next==Operation::Restore || next==Operation::Park)?State::Restoring:
        next==Operation::Recover?State::Recovering:next==Operation::Acknowledge?State::Acknowledging:State::Closing);
    const auto connection=native;const auto id=session;
    auto candidate=configuration;
    if(next==Operation::Apply)candidate=payload["configuration"].toObject();
    else if(next==Operation::Extend || next==Operation::Routes)candidate["capture_prefixes"]=payload["capture_prefixes"];
    worker.setFuture(QtConcurrent::run([connection,id,owner,next,payload,candidate]{
        Reply result;
        result.configuration=candidate;
        QElapsedTimer elapsed;elapsed.start();
        struct InvalidReply { const char *field; };
        const char *phase="connect control channel";
        auto failed=[&](DWORD code){
            auto value=failure(code);
            value.detail=QStringLiteral("Windows network %1 failed during %2 (%3, %4 ms).")
                .arg(name(next),phase).arg(code).arg(elapsed.elapsed());
            return value;
        };
        try{
            auto pipe=connection->connection(id);
            QJsonObject request{{"version",int(WindowsNetworkContract::Protocol)},{"session",text(id)},{"operation",name(next)},{"owner",owner.isNull()?QJsonValue(QJsonValue::Null):QJsonValue(text(owner))}};
            for(auto field=payload.begin();field!=payload.end();++field)request.insert(field.key(),field.value());
            phase="send control request";
            sendWindowsControlMessage(*pipe,QJsonDocument(request).toJson(QJsonDocument::Compact).toStdString());
            phase="await helper response";
            const auto response=receiveWindowsControlMessage(*pipe,WindowsNetworkContract::ControlTimeoutMs);
            const auto reply=QJsonDocument::fromJson(QByteArray::fromStdString(response)).object();
            if(reply.size()!=7 || reply["version"].toInteger(-1)!=WindowsNetworkContract::Protocol || reply["session"].toString()!=text(id)
                || reply["operation"].toString()!=name(next) || !reply["ok"].isBool() || !reply["error"].isDouble() || !reply["owners"].isArray()
                || (!reply["device"].isNull() && !reply["device"].isObject()))
                throw InvalidReply{"envelope"};
            if(!reply["ok"].toBool()){
                phase="execute helper operation";
                result.result=failed(static_cast<DWORD>(reply["error"].toInteger(ERROR_INVALID_DATA)));
            }
            else{
                if(reply["error"].toInteger(-1)!=0)throw InvalidReply{"error"};
                for(const auto &item:reply["owners"].toArray()){
                    const auto record=item.toObject();const auto value=record["owner"].toString();const QUuid uuid(value);const auto phase=record["phase"].toString();
                    if(record.size()!=3 || uuid.isNull() || text(uuid)!=value || !record["live"].isBool() || (phase!="declared" && phase!="restoring" && phase!="restored"))throw InvalidReply{"ownership_receipt"};
                    result.owners.append(record);
                }
                result.device=reply["device"].toObject();
                if(!result.device.isEmpty()){
                    const auto value=result.device["guid"].toString();const QUuid uuid(value);
                    bool valid=false;const auto luid=result.device["luid"].toString().toULongLong(&valid);
                    const auto index=result.device["index"].toInteger(0);
                    if(result.device.size()!=10 || uuid.isNull() || text(uuid)!=value || !valid || !luid || QString::number(luid)!=result.device["luid"].toString()
                        || index<=0 || index>MAXDWORD || result.device["name"].toString().isEmpty())throw InvalidReply{"device_identity"};
                    const auto dns=result.device["dns_id"];
                    if(!dns.isNull() && (QUuid(dns.toString()).isNull() || text(QUuid(dns.toString()))!=dns.toString()))throw InvalidReply{"dns_identity"};
                    if(!result.device["original_dns"].isArray() || !WindowsNetworkOwnership::bindingsMatch(candidate,result.device["original_dns"].toArray()))
                        throw InvalidReply{"original_dns"};
                    const auto times=result.device["setup_ms"].toArray();
                    if(times.size()!=3)throw InvalidReply{"setup_ms"};
                    for(const auto &time:times)if(time.toInteger(-1)<0 || time.toInteger(-1)>MAXDWORD)
                        throw InvalidReply{"setup_ms_item"};
                }
                if(next==Operation::Apply){
                    const auto expected=payload["configuration"].toObject();
                    if(result.device["address"]!=expected["address"] || result.device["peer"]!=expected["peer"] || result.device["mtu"]!=expected["mtu"])throw InvalidReply{"applied_device"};
                    phase="connect packet channel";
                    connection->connectPackets(id);
                    const auto times=result.device["setup_ms"].toArray();
                    qInfo().noquote()<<QStringLiteral("Windows network apply stages: ownership %1 ms, adapter/routes %2 ms, DNS %3 ms; %4 capture prefixes, %5 campus DNS scopes, %6 original DNS providers")
                        .arg(times[0].toInteger()).arg(times[1].toInteger()).arg(times[2].toInteger())
                        .arg(expected["capture_prefixes"].toArray().size()).arg(expected["dns_domains"].toArray().size())
                        .arg(expected["original_dns"].toArray().size());
                }
                if(next==Operation::Restore || next==Operation::Park)connection->closePackets();
                if(next==Operation::Close){
                    phase="confirm helper exit";
                    const unsigned char received=1;pipe->write(&received,1,WindowsNetworkContract::ControlTimeoutMs);
                    const HANDLE waits[]{connection->server,connection->cancelled};
                    const auto state=WaitForMultipleObjects(2,waits,FALSE,WindowsNetworkContract::ControlTimeoutMs);
                    if(state!=WAIT_OBJECT_0)throw std::system_error(state==WAIT_OBJECT_0+1?ERROR_OPERATION_ABORTED:state==WAIT_TIMEOUT?ERROR_TIMEOUT:GetLastError(),std::system_category());
                    DWORD code;
                    if(!GetExitCodeProcess(connection->server,&code))throw std::system_error(GetLastError(),std::system_category());
                    if(code!=0){
                        qWarning("windows_helper close exit_code=%lu",code);
                        result.result={Status::Failed,"Windows control close failed."};
                    }
                }
            }
        }catch(const std::system_error &error){result.result=failed(error.code().value());}
        catch(const InvalidReply &error){
            qWarning("windows_helper operation=%s invalid_reply=%s elapsed_ms=%lld",name(next),error.field,elapsed.elapsed());
            result.result={Status::Failed,"Invalid Windows network control response."};
        }catch(const std::exception &){
            qWarning("windows_helper operation=%s stage=%s elapsed_ms=%lld",name(next),phase,elapsed.elapsed());
            result.result={Status::Failed,"Invalid Windows network control response."};
        }
        if(!result.result.succeeded())result.result.mayHaveChanged=next!=Operation::Inspect;
        if(next!=Operation::Routes && next!=Operation::Extend)
            qInfo().noquote()<<QStringLiteral("Windows network %1: %2, %3 ms").arg(name(next),result.result.succeeded()?"completed":"failed").arg(elapsed.elapsed());
        if(!result.result.succeeded() || next==Operation::Close)connection->stop();
        return result;
    }));
}
void WindowsNetworkHelperClient::recover(const QUuid &owner){request(Operation::Recover,owner);}
void WindowsNetworkHelperClient::cleanupRestored(const QUuid &owner){request(Operation::Acknowledge,owner);}
void WindowsNetworkHelperClient::apply(const QJsonObject &value){request(Operation::Apply,session,{{"configuration",value}});}
void WindowsNetworkHelperClient::reconcile(const QStringList &prefixes,bool refreshDNS){request(Operation::Routes,session,{{"capture_prefixes",QJsonArray::fromStringList(prefixes)},{"refresh_dns",refreshDNS}});}
void WindowsNetworkHelperClient::extend(const QStringList &addresses){
    QStringList prefixes;for(const auto &item:configuration["capture_prefixes"].toArray())prefixes.append(item.toString());
    for(const auto &value:addresses)prefixes.append(value+"/32");prefixes.removeDuplicates();prefixes.sort();
    request(Operation::Extend,session,{{"capture_prefixes",QJsonArray::fromStringList(prefixes)},{"refresh_dns",false}});
}
void WindowsNetworkHelperClient::quiesce(){request(Operation::Quiesce,session);}
void WindowsNetworkHelperClient::restore(){request(Operation::Restore,session);}
void WindowsNetworkHelperClient::park(){request(Operation::Park,session);}
void WindowsNetworkHelperClient::release(){
    if(current!=State::Ready || !device.isEmpty() || !configuration.isEmpty() || !owners.isEmpty()){
        emit finished(Operation::Release,{Status::Failed,"Network ownership has not been released.",true});return;
    }
    setState(State::Idle);emit finished(Operation::Release,{});
}
quint64 WindowsNetworkHelperClient::packetPipeHandle() const{if(!native)return 0;std::lock_guard<std::mutex> guard(native->mutex);return native->packets?quint64(reinterpret_cast<quintptr>(native->packets->handle())):0;}
quint32 WindowsNetworkHelperClient::helperPID() const{return native?GetProcessId(native->server):0;}
void WindowsNetworkHelperClient::close(){if(current==State::Idle && native)setState(State::Ready);if(current==State::Ready || current==State::Active || current==State::Quiesced)request(Operation::Close);else cancel();}
void WindowsNetworkHelperClient::cancel(){
    if(current==State::Idle)return;
    ++serial;
    stopMonitoring();
    if(native)native->stop();
    if(worker.isRunning()){setState(State::Cancelling);return;}
    if(launcher.state()!=QProcess::NotRunning){setState(State::Cancelling);launcher.kill();return;}
    native.reset();owners={};device={};configuration={};complete({Status::Cancelled,"Network permission operation cancelled.",true});
}
void WindowsNetworkHelperClient::stopMonitoring(){if(monitor){monitor->setEnabled(false);monitor->deleteLater();monitor=nullptr;}}
