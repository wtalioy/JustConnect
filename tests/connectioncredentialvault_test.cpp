#include "application/connectioncredentialvault.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSettings>
#include <QSet>
#include <QTemporaryDir>
#include <QUuid>
#include <functional>
#include <iostream>
#include <stdexcept>

namespace {
using Status=CredentialStatus;
void require(bool okay,const char *message) {if (!okay) throw std::runtime_error(message);}
void expect(const CredentialResult &result,Status status,const char *message) {require(result.status==status,message);}
class Store final:public CredentialStore {
public:
    QHash<QString,QByteArray> values;
    QSet<QString> temporary;
    bool sessionOnly=false;
    QString deniedExistingKey;
    Status readStatus=Status::Success,writeStatus=Status::Success,removeStatus=Status::Success;
    bool loseWrite=false,loseRemoval=false;
    std::function<void()> afterWrite;
    CredentialResult read(const QString &key) override {
        if (key==deniedExistingKey && values.contains(key)) return {Status::PermissionDenied,{}};
        if (readStatus!=Status::Success) return {readStatus,{}};
        return values.contains(key) ? CredentialResult{Status::Success,values.value(key),0,temporary.contains(key)} : CredentialResult{Status::NotFound,{}};
    }
    CredentialResult write(const QString &key,const QByteArray &value) override {
        if (key==deniedExistingKey && values.contains(key)) return {Status::PermissionDenied,{}};
        if (writeStatus!=Status::Success) return {writeStatus,{}};
        if (!loseWrite) {
            values.insert(key,value);
            if (sessionOnly) temporary.insert(key); else temporary.remove(key);
        }
        if (afterWrite) afterWrite();
        return {Status::Success,{},0,sessionOnly};
    }
    CredentialResult remove(const QString &key) override {
        if (removeStatus!=Status::Success) return {removeStatus,{}};
        if (!loseRemoval) {
            values.remove(key);
            temporary.remove(key);
            if (key==deniedExistingKey) deniedExistingKey.clear();
        }
        return {Status::Success,{}};
    }
};
QString newScope() {return QUuid::createUuid().toString(QUuid::WithoutBraces);}
ConnectionOptions profile() {
    ConnectionOptions p;
    p.endpoint.server="vpn.example.invalid";p.endpoint.port=443;p.endpoint.authType="psw";
    p.endpoint.loginDomain="preset";p.endpoint.authId="opaque-id";p.endpoint.authSubType="password";
    p.credentials={"alice",QString("fixture password")+QChar(0)+QString::fromUtf8("\xe5\xaf\x86\xe7\xa0\x81"),"fixture TOTP"};
    return p;
}
QByteArray bytes(const QString &path) {QFile file(path);require(file.open(QIODevice::ReadOnly),"read fixture");return file.readAll();}
void write(const QString &path,const QByteArray &value) {
    QFile file(path);require(file.open(QIODevice::WriteOnly) && file.write(value)==value.size(),"write fixture");
}
void legacy(QSettings &settings,const ConnectionOptions &p) {
    settings.setValue("Credential/Username",p.credentials.username);
    settings.setValue("Credential/Password",QString::fromLatin1(p.credentials.password.toUtf8().toBase64()));
    settings.setValue("Credential/TOTPSecret",p.credentials.totpSecret);
    settings.setValue("JustConnect/ServerAddress",p.endpoint.server);
    settings.setValue("Unknown/Value","retained configuration");settings.sync();
    require(settings.status()==QSettings::NoError,"persist legacy fixture");
}
void isolatedIdentities() {
    Store store;ConnectionCredentialVault vault(store);const auto scope=newScope();auto p=profile();
    expect(vault.save(scope,p),Status::Success,"save and verify");
    ConnectionCredentials loaded;
    expect(vault.load(scope,p,loaded),Status::Success,"read credentials");
    require(loaded.username==p.credentials.username && loaded.password==p.credentials.password && loaded.totpSecret==p.credentials.totpSecret,"saved credentials round trip");
    QList<ConnectionOptions> others;
    auto other=p;other.endpoint.server="other.example.invalid";others.append(other);
    other=p;other.endpoint.port=8443;others.append(other);
    other=p;other.endpoint.loginDomain="other";others.append(other);
    other=p;other.endpoint.authType="radius";others.append(other);
    other=p;other.endpoint.authId="other-id";others.append(other);
    other=p;other.endpoint.authSubType="other-subtype";others.append(other);
    other=p;other.endpoint.phone="86-123456";others.append(other);
    other=p;other.credentials.username="bob";others.append(other);
    for (const auto &identity:others) {
        loaded=p.credentials;
        expect(vault.load(scope,identity,loaded),Status::NotFound,"another identity cannot reuse credentials");
        require(loaded.password.isEmpty() && loaded.totpSecret.isEmpty(),"failed load clears prior credentials");
        expect(vault.save(scope,identity),Status::Success,"save separate identity");
    }
    expect(vault.load(newScope(),p,loaded),Status::NotFound,"profiles do not share credentials");
    auto network=p;network.endpoint.server=network.endpoint.server.toUpper();network.tls.verify=false;
    network.dns.secondary="10.0.0.2";network.proxy.httpBind="127.0.0.1:12345";
    expect(vault.load(scope,network,loaded),Status::Success,"network and TLS preferences preserve identity");
    const auto originalKey=ConnectionCredentialVault::key(scope,p);
    p.credentials.password="replacement";expect(vault.save(scope,p),Status::Success,"replace current password");
    require(ConnectionCredentialVault::key(scope,p)==originalKey,"password changes do not orphan credentials");
    QTemporaryDir folder;QSettings settings(folder.filePath("clear.ini"),QSettings::IniFormat);
    settings.setValue("Credential/Username",p.credentials.username);
    expect(vault.clear(settings,scope,p),Status::Success,"verified scoped removal");
    expect(vault.load(scope,p,loaded),Status::NotFound,"deleted identity remains absent");
    for (const auto &identity:others) expect(vault.load(scope,identity,loaded),Status::Success,"deletion preserves other identities");
    expect(vault.save({},p),Status::InvalidArgument,"empty namespace rejected");
    p.credentials.username.clear();expect(vault.save(scope,p),Status::InvalidArgument,"unbound password rejected");
}
void authenticationCacheIsSeparateAndScoped() {
    Store store;ConnectionCredentialVault vault(store);const auto scope=newScope();auto p=profile();
    const AuthenticationCache original{"canonical-account",QByteArray("opaque cookie")+QByteArray(1,'\0')+"device"};
    expect(vault.save(scope,p),Status::Success,"save independent password");
    expect(vault.saveAuthenticationCache(scope,p,original),Status::Success,"save authentication cache and verify");
    AuthenticationCache loaded;ConnectionCredentialVault reopened(store);
    expect(reopened.loadAuthenticationCache(scope,p,loaded),Status::Success,"read authentication cache through a fresh service");
    require(loaded.account==original.account && loaded.data==original.data,"canonical account and opaque cache round trip");
    auto other=p;other.credentials.username="bob";
    expect(vault.loadAuthenticationCache(scope,other,loaded),Status::NotFound,"other account cannot use cache");
    require(loaded.account.isEmpty() && loaded.data.isEmpty(),"missing cache exposes no previous material");
    expect(vault.saveAuthenticationCache(scope,other,{"other-account","other authentication"}),Status::Success,"save other account cache");
    const auto otherScope=newScope();expect(vault.saveAuthenticationCache(otherScope,p,original),Status::Success,"save other namespace cache");
    const auto id=ConnectionCredentialVault::authenticationCacheKey(scope,p),otherId=ConnectionCredentialVault::authenticationCacheKey(scope,other);
    const auto another=store.values.value(otherId),saved=store.values.value(id);
    store.values[id]=another;
    expect(vault.loadAuthenticationCache(scope,p,loaded),Status::InvalidArgument,"foreign binding cannot be delivered under a different key");
    require(loaded.data.isEmpty() && loaded.account.isEmpty(),"foreign cache result has no data");store.values[id]=saved;
    auto network=p;network.endpoint.server=network.endpoint.server.toUpper();network.tls.verify=false;network.proxy.httpBind="127.0.0.1:23456";
    expect(vault.loadAuthenticationCache(scope,network,loaded),Status::Success,"network and TLS choices preserve account cache");
    expect(vault.clearAuthenticationCache(scope,p),Status::Success,"explicit cache removal verified");
    expect(vault.loadAuthenticationCache(scope,p,loaded),Status::NotFound,"cleared cache stays absent");
    ConnectionCredentials credentials;expect(vault.load(scope,p,credentials),Status::Success,"cache clear preserves password and TOTP");
    require(credentials.password==p.credentials.password && credentials.totpSecret==p.credentials.totpSecret,"independent secrets retained");
    expect(vault.loadAuthenticationCache(scope,other,loaded),Status::Success,"cache clear preserves other account");
    expect(vault.loadAuthenticationCache(otherScope,p,loaded),Status::Success,"cache clear preserves other profile namespace");
    expect(vault.saveAuthenticationCache(scope,p,original),Status::Success,"restore original cache");
    store.deniedExistingKey=id;
    expect(reopened.loadAuthenticationCache(scope,p,loaded),Status::PermissionDenied,"old cache denied after signing identity changes");
    const AuthenticationCache replacement{original.account,"fresh authentication"};
    store.removeStatus=Status::PermissionDenied;
    expect(vault.saveAuthenticationCache(scope,p,replacement),Status::PermissionDenied,"denied native deletion stops replacement");
    require(store.values.value(id)==saved,"denied deletion preserves the old cache");
    store.removeStatus=Status::Success;
    expect(vault.saveAuthenticationCache(scope,p,replacement),Status::Success,"fresh login replaces only the unreadable cache");
    expect(reopened.loadAuthenticationCache(scope,p,loaded),Status::Success,"reopen the new cache");
    require(loaded.data==replacement.data && store.values.value(otherId)==another,"replacement preserves other account data");
    expect(vault.load(scope,p,credentials),Status::Success,"replacement preserves password and TOTP");
    require(credentials.password==p.credentials.password && credentials.totpSecret==p.credentials.totpSecret,"replacement leaves credentials intact");
    QTemporaryDir folder;QSettings settings(folder.filePath("clear-password.ini"),QSettings::IniFormat);settings.setValue("Credential/Username",p.credentials.username);
    expect(vault.clear(settings,scope,p),Status::Success,"clear password independently");
    expect(vault.loadAuthenticationCache(scope,p,loaded),Status::Success,"password clear preserves authentication cache");
    expect(vault.saveAuthenticationCache({},p,original),Status::InvalidArgument,"invalid profile namespace rejected");
    auto sso=p;sso.endpoint.authType="httpsOauth2";sso.credentials.username=original.account;
    expect(vault.saveAuthenticationCache(scope,sso,original),Status::Success,"SSO cache binds the selected canonical account");
    expect(vault.saveAuthenticationCache(scope,sso,{"other-account","other cookies"}),Status::InvalidArgument,"SSO cache cannot be saved under another selected account");
    const auto ssoId=ConnectionCredentialVault::authenticationCacheKey(scope,sso);
    auto transplanted=QJsonDocument::fromJson(store.values.value(ssoId)).object();transplanted["account"]="other-account";
    store.values[ssoId]=QJsonDocument(transplanted).toJson(QJsonDocument::Compact);
    expect(vault.loadAuthenticationCache(scope,sso,loaded),Status::InvalidArgument,"mismatched SSO owner is rejected before reaching the core");
    require(loaded.account.isEmpty() && loaded.data.isEmpty(),"foreign SSO owner exposes no cookies");
    p.credentials.username.clear();p.endpoint.authType="httpsOauth2";p.endpoint.phone="86-123456";
    expect(vault.saveAuthenticationCache(scope,p,original),Status::InvalidArgument,"leftover SMS phone cannot bind an anonymous SSO account");
    p.endpoint.authType="smsCheckCode";
    expect(vault.saveAuthenticationCache(scope,p,original),Status::Success,"SMS account may bind its configured phone before a canonical username is known");
    p.endpoint.phone.clear();
    expect(vault.saveAuthenticationCache(scope,p,original),Status::InvalidArgument,"anonymous cache cannot be persisted");
}
void authenticationCacheFailuresAndCorruption() {
    Store store;ConnectionCredentialVault vault(store);const auto scope=newScope();const auto p=profile();
    const AuthenticationCache original{"canonical-account","old authentication"},replacement{"canonical-account","new authentication"};
    expect(vault.saveAuthenticationCache(scope,p,original),Status::Success,"cache fixture");
    const auto id=ConnectionCredentialVault::authenticationCacheKey(scope,p);
    const auto saved=store.values.value(id);
    AuthenticationCache loaded;
    for (const auto status:{Status::Locked,Status::Unavailable,Status::PermissionDenied,Status::Cancelled,Status::Limit,Status::Failed}) {
        store.readStatus=status;loaded=original;
        expect(vault.loadAuthenticationCache(scope,p,loaded),status,"native read failure reported");
        require(loaded.account.isEmpty() && loaded.data.isEmpty() && store.values.value(id)==saved,"failed cache load retains native value and exposes no data");
        store.readStatus=Status::Success;store.writeStatus=status;
        expect(vault.saveAuthenticationCache(scope,p,replacement),status,"native cache write failure reported");
        require(store.values.value(id)==saved,"rejected cache write preserves existing material");store.writeStatus=Status::Success;
        store.removeStatus=status;expect(vault.clearAuthenticationCache(scope,p),status,"native cache clear failure reported");
        require(store.values.value(id)==saved,"rejected cache removal retains current material");store.removeStatus=Status::Success;
    }
    store.loseWrite=true;expect(vault.saveAuthenticationCache(scope,p,replacement),Status::Failed,"unverified write cannot report success");
    require(store.values.value(id)==saved,"lost write preserves old cache");store.loseWrite=false;
    store.loseRemoval=true;expect(vault.clearAuthenticationCache(scope,p),Status::Failed,"unverified removal cannot report success");store.loseRemoval=false;
    store.afterWrite=[&]{store.readStatus=Status::Locked;};
    expect(vault.saveAuthenticationCache(scope,p,replacement),Status::Locked,"successful native write with failed verification is not confirmed");
    store.afterWrite={};store.readStatus=Status::Success;
    expect(vault.loadAuthenticationCache(scope,p,loaded),Status::Success,"native write may already have completed despite failed verification");
    require(loaded.data==replacement.data,"verification failure does not claim an atomic rollback");
    expect(vault.saveAuthenticationCache(scope,p,original),Status::Success,"restore cache after verification failure");
    expect(vault.saveAuthenticationCache(scope,p,{"",original.data}),Status::InvalidArgument,"unconfirmed account rejected");
    expect(vault.saveAuthenticationCache(scope,p,{original.account,{}}),Status::InvalidArgument,"empty authentication rejected");
    expect(vault.saveAuthenticationCache(scope,p,{original.account,QByteArray(CredentialStore::MaxBytes+1,'x')}),Status::Limit,"oversized cache rejected");
    require(store.values.value(id)==saved,"invalid cache save retains valid material");
    for (const auto &bad:QList<QByteArray>{"invalid JSON","{}",R"({"version":1,"binding":"wrong","account":"canonical-account","data":"YQ=="})"}) {
        store.values[id]=bad;loaded=original;
        expect(vault.loadAuthenticationCache(scope,p,loaded),Status::InvalidArgument,"corrupt cache envelope rejected");
        require(loaded.account.isEmpty() && loaded.data.isEmpty() && store.values.value(id)==bad,"corrupt cache is not delivered or silently deleted");
    }
    auto object=QJsonDocument::fromJson(saved).object();object["version"]=2;const auto future=QJsonDocument(object).toJson(QJsonDocument::Compact);store.values[id]=future;
    expect(vault.loadAuthenticationCache(scope,p,loaded),Status::Conflict,"unknown future cache format retained");require(store.values.value(id)==future,"future cache format not erased");
    object["version"]=1;object["data"]="not base64?";store.values[id]=QJsonDocument(object).toJson(QJsonDocument::Compact);
    expect(vault.loadAuthenticationCache(scope,p,loaded),Status::InvalidArgument,"corrupt encoded data rejected");
    require(loaded.account.isEmpty() && loaded.data.isEmpty(),"corrupt bytes never escape");
}

void temporaryStoragePreservesOriginals() {
    QTemporaryDir folder;require(folder.isValid(),"migration fixture");
    QSettings settings(folder.filePath("legacy.ini"),QSettings::IniFormat);
    const auto p=profile();legacy(settings,p);
    const auto scope=ConnectionCredentialVault::ensureScope(settings);
    const auto cache=folder.filePath("cache");
    write(cache,"legacy fixture");
    const auto original=bytes(settings.fileName());
    Store store;store.sessionOnly=true;
    ConnectionCredentialVault vault(store);
    for (int i=0;i<2;++i) {
        expect(vault.migrate(settings,scope,p),Status::Unavailable,"session-only password readback is not durable");
        expect(vault.quarantine(cache,scope),Status::Unavailable,"session-only archive is not durable");
        require(bytes(settings.fileName())==original && bytes(cache)=="legacy fixture","retry preserves both originals byte for byte");
    }
    ConnectionCredentials loaded;
    require(vault.load(scope,p,loaded).sessionOnly && loaded.password==p.credentials.password,"temporary credential reads stay identifiable");
    store.sessionOnly=false;
    expect(vault.migrate(settings,scope,p),Status::Success,"retry after keyring recovery");
    expect(vault.quarantine(cache,scope),Status::Success,"archive after keyring recovery");
    require(store.temporary.isEmpty() && !QFile::exists(cache) && !settings.contains("Credential/Password")
        && store.values.value(ConnectionCredentialVault::legacyCacheKey(scope))=="legacy fixture"
        && vault.load(scope,p,loaded).succeeded() && loaded.totpSecret==p.credentials.totpSecret,
        "originals are removed only after both verified persistent writes");
}
void verifiedMigration() {
    QTemporaryDir folder;require(folder.isValid(),"migration directory");
    Store store;ConnectionCredentialVault vault(store);const auto p=profile();const auto path=folder.filePath("legacy.ini");
    QString scope;
    {
        QSettings settings(path,QSettings::IniFormat);legacy(settings,p);
        scope=ConnectionCredentialVault::ensureScope(settings);require(!scope.isEmpty(),"persistent namespace");
        settings.setValue("Credential/OtherAccount/Ticket","other ticket");settings.sync();
        const auto before=bytes(path);
        for (const auto status:{Status::Locked,Status::Unavailable,Status::PermissionDenied,Status::Cancelled,Status::Limit,Status::Failed}) {
            store.writeStatus=status;
            expect(vault.migrate(settings,scope,p),status,"migration propagates store failure");
            require(bytes(path)==before && settings.contains("Credential/Password") && settings.contains("Credential/TOTPSecret"),"failed migration retains exact source");
        }
        store.writeStatus=Status::Success;store.loseWrite=true;
        expect(vault.migrate(settings,scope,p),Status::Failed,"successful write without readback is rejected");
        require(bytes(path)==before,"missing readback preserves plaintext for retry");store.loseWrite=false;
        expect(vault.migrate(settings,scope,p),Status::Success,"verified migration removes legacy keys");
        require(!settings.contains("Credential/Password") && !settings.contains("Credential/TOTPSecret")
            && settings.value("Credential/OtherAccount/Ticket")=="other ticket" && settings.value("Unknown/Value")=="retained configuration","migration preserves configuration and another account");
    }
    QSettings restarted(path,QSettings::IniFormat);
    require(ConnectionCredentialVault::ensureScope(restarted)==scope,"restart keeps namespace");
    ConnectionCredentials loaded;
    expect(vault.load(scope,p,loaded),Status::Success,"restart reads secure migrated credentials");
    require(loaded.password==p.credentials.password && loaded.totpSecret==p.credentials.totpSecret,"migrated values survive source cleanup");
    legacy(restarted,p);
    auto newer=p;newer.credentials.password="newer secure password";expect(vault.save(scope,newer),Status::Success,"save newer password");
    const auto stale=bytes(path);
    expect(vault.migrate(restarted,scope,p),Status::Conflict,"stale source must not replace newer secure password");
    require(bytes(path)==stale,"conflicting legacy source retained");
    expect(vault.load(scope,p,loaded),Status::Success,"newer password remains accessible");require(loaded.password==newer.credentials.password,"stale migration did not overwrite secure value");
    restarted.setValue("Credential/Password","%%%bad-base64");restarted.sync();const auto invalid=bytes(path);
    expect(vault.migrate(restarted,scope,p),Status::InvalidArgument,"malformed legacy encoding rejected");require(bytes(path)==invalid,"malformed legacy value preserved");
}
void interruptedMigration()
{
    QTemporaryDir folder;require(folder.isValid(),"interrupted migration directory");
    const auto p=profile();const auto scope=newScope();
    Store store;ConnectionCredentialVault vault(store);
    QSettings settings(folder.filePath("legacy.ini"),QSettings::IniFormat);legacy(settings,p);
    const auto before=bytes(settings.fileName());
    store.afterWrite=[&]{store.readStatus=Status::Locked;};
    expect(vault.migrate(settings,scope,p),Status::Locked,"readback lock prevents plaintext removal");
    require(bytes(settings.fileName())==before,"readback failure retains exact source");
    store.readStatus=Status::Success;store.afterWrite={};
    expect(vault.migrate(settings,scope,p),Status::Success,"unlock permits safe retry");
    legacy(settings,p);store.values.clear();
    store.afterWrite=[&]{settings.setValue("Credential/Password",QString::fromLatin1(QByteArray("changed source password").toBase64()));settings.sync();};
    expect(vault.migrate(settings,scope,p),Status::Cancelled,"late migration cannot remove replaced source credentials");
    require(QByteArray::fromBase64(settings.value("Credential/Password").toByteArray())=="changed source password"
        && settings.contains("Credential/TOTPSecret"),"changed source retained for its own migration");
    settings.setValue(ConnectionCredentialVault::ScopeSetting,"invalid namespace");settings.sync();
    require(ConnectionCredentialVault::ensureScope(settings).isEmpty() && settings.value(ConnectionCredentialVault::ScopeSetting)=="invalid namespace","invalid scope is not silently replaced or shared");
}

void migrationSaveFailure() {
    QTemporaryDir folder;require(folder.isValid(),"failure directory");
    Store store;ConnectionCredentialVault vault(store);const auto p=profile();const auto path=folder.filePath("legacy.ini"),backup=folder.filePath("saved.ini");
    QString scope;QByteArray original;
    {
        QSettings settings(path,QSettings::IniFormat);legacy(settings,p);scope=ConnectionCredentialVault::ensureScope(settings);original=bytes(path);
        store.afterWrite=[&]{require(QFile::rename(path,backup) && QDir().mkdir(path),"make real configuration commit fail");};
        expect(vault.migrate(settings,scope,p),Status::Failed,"failed INI removal reported");
        require(settings.contains("Credential/Password") && settings.contains("Credential/TOTPSecret") && bytes(backup)==original,"failed INI commit retains retry values and original file");
    }
    require(QDir().rmdir(path) && QFile::rename(backup,path),"restore writable configuration");store.afterWrite={};
    QSettings retry(path,QSettings::IniFormat);
    expect(vault.migrate(retry,scope,p),Status::Success,"restart retries completed secure copy");
    require(!retry.contains("Credential/Password") && !retry.contains("Credential/TOTPSecret"),"successful retry removes legacy keys");
}
void corruptAndFailedOperations() {
    Store store;ConnectionCredentialVault vault(store);const auto scope=newScope();auto p=profile();
    expect(vault.save(scope,p),Status::Success,"initial credentials");const auto key=ConnectionCredentialVault::key(scope,p);const auto saved=store.values.value(key);
    auto blank=p;blank.credentials.password.clear();blank.credentials.totpSecret.clear();
    expect(vault.save(scope,blank),Status::InvalidArgument,"empty save cannot implicitly delete an existing credential");
    require(store.values.value(key)==saved,"only the explicit deletion operation can remove a credential");
    store.loseWrite=true;p.credentials.password="new";
    expect(vault.save(scope,p),Status::Failed,"mismatched write readback rejected");store.loseWrite=false;
    QTemporaryDir folder;QSettings settings(folder.filePath("clear.ini"),QSettings::IniFormat);
    settings.setValue("Credential/Username",p.credentials.username);
    store.loseRemoval=true;expect(vault.clear(settings,scope,p),Status::Failed,"unconfirmed deletion rejected");store.loseRemoval=false;
    p.credentials.password=QString(CredentialStore::MaxBytes,'x');
    expect(vault.save(scope,p),Status::Limit,"oversized password cannot replace saved credentials");
    require(store.values.value(key)==saved,"failed save and remove retain original value");
    ConnectionCredentials loaded;
    for (const auto &value:QList<QByteArray>{"invalid JSON","[]",R"({"version":2,"password":"secret","totp_secret":""})",R"({"version":1,"password":"secret"})",QByteArray(CredentialStore::MaxBytes+1,'x')}) {
        store.values[key]=value;loaded=p.credentials;
        const auto result=vault.load(scope,p,loaded);
        require(!result.succeeded() && loaded.password.isEmpty() && loaded.totpSecret.isEmpty(),"corrupt or oversized data yields no credentials");
    }
    store.values[key]=saved;store.readStatus=Status::Locked;loaded=p.credentials;
    expect(vault.load(scope,p,loaded),Status::Locked,"read failure stays distinct");require(loaded.password.isEmpty(),"locked store exposes no stale password");
}
void unboundAndFutureLegacy() {
    QTemporaryDir folder;Store store;ConnectionCredentialVault vault(store);const auto scope=newScope();auto p=profile();
    QSettings settings(folder.filePath("unconfirmed.ini"),QSettings::IniFormat);legacy(settings,p);
    p.endpoint.server.clear();
    expect(vault.migrate(settings,scope,p),Status::Success,"unconfirmed credentials can be sealed without assigning an account");
    require(!settings.contains("Credential/Password") && store.values.size()==1,"verified unbound archive replaces legacy plaintext");
    ConnectionCredentials loaded;
    expect(vault.load(scope,profile(),loaded),Status::NotFound,"confirming an address never automatically reuses unbound credentials");
    store.loseRemoval=true;
    expect(vault.clear(settings,scope,p),Status::Failed,"archive deletion requires verification");
    store.loseRemoval=false;
    expect(vault.clear(settings,scope,p),Status::Success,"explicit clear removes the unbound archive");
    require(store.values.isEmpty(),"unbound archive removed");
    p=profile();legacy(settings,p);settings.setValue("Common/ConfigVersion",999);settings.sync();const auto future=bytes(settings.fileName());
    expect(vault.migrate(settings,scope,p),Status::InvalidArgument,"future credential format is not guessed");
    expect(vault.clear(settings,scope,p),Status::InvalidArgument,"future credential values are preserved for their owning version");
    require(bytes(settings.fileName())==future && store.values.isEmpty(),"future source left unchanged");
    settings.setValue("Common/ConfigVersion",9);settings.setValue("Credential/Password",42);settings.sync();
    expect(vault.migrate(settings,scope,p),Status::InvalidArgument,"unexpected legacy variant type is not decoded or deleted");
    require(settings.value("Credential/Password").toInt()==42 && ConnectionCredentialVault::hasLegacyCredentials(settings),"unsupported value remains pending");
    legacy(settings,p);expect(vault.migrate(settings,scope,p),Status::Success,"known legacy version still migrates");
    auto other=p;other.credentials.username="bob";expect(vault.save(scope,other),Status::Success,"other account saved");
    legacy(settings,p);expect(vault.clear(settings,scope,p),Status::Success,"explicit clear removes both native and pending legacy credentials");
    expect(vault.load(scope,p,loaded),Status::NotFound,"cleared account cannot reload");
    expect(vault.load(scope,other,loaded),Status::Success,"clear leaves other account intact");
    require(!settings.contains("Credential/Password") && !settings.contains("Credential/TOTPSecret") && settings.value("Unknown/Value")=="retained configuration","clear preserves public and unknown fields");
}
void clearsOnlySelectedLegacyCache() {
    QTemporaryDir folder;Store store;ConnectionCredentialVault vault(store);const auto scope=newScope(),other=newScope();
    const auto path=folder.filePath("old-cache.json");const auto id=ConnectionCredentialVault::legacyCacheKey(scope);
    write(path,"unmigrated cookie");store.values[id]="sealed cookie";
    store.values[ConnectionCredentialVault::legacyCacheKey(other)]="other profile";
    const auto p=profile();expect(vault.save(scope,p),Status::Success,"seed independent credentials");
    expect(vault.saveAuthenticationCache(scope,p,{"canonical-account","current cookie"}),Status::Success,"seed bound authentication");
    const auto original=store.values;
    for (const auto status:{Status::Locked,Status::PermissionDenied,Status::Unavailable,Status::Cancelled,Status::Failed}) {
        store.removeStatus=status;expect(vault.clearLegacyCache(path,scope),status,"archive removal failure is reported");
        require(bytes(path)=="unmigrated cookie" && store.values==original,"failed archive deletion preserves the raw file and all records");
    }
    store.removeStatus=Status::Success;store.loseRemoval=true;
    expect(vault.clearLegacyCache(path,scope),Status::Failed,"unverified archive removal is not success");
    require(QFileInfo::exists(path),"unverified archive removal retains raw cache");store.loseRemoval=false;
    expect(vault.clearLegacyCache(folder.path(),scope),Status::InvalidArgument,"directory is not a legacy cache");
#ifdef Q_OS_UNIX
    const auto alias=folder.filePath("link");require(QFile::link(path,alias),"legacy cleanup symlink fixture");
    expect(vault.clearLegacyCache(alias,scope),Status::InvalidArgument,"cleanup refuses a symbolic link");
    require(store.values==original && QFileInfo::exists(path),"invalid paths do not erase archive or target");
#endif
    expect(vault.clearLegacyCache(path,scope),Status::Success,"explicit legacy cleanup removes both forms");
    auto remaining=original;remaining.remove(id);
    require(!QFileInfo::exists(path) && store.values==remaining,"legacy cleanup preserves credentials, bound cache and other profiles");
    expect(vault.clearLegacyCache(path,scope),Status::Success,"legacy cleanup is idempotent");
    store.values[id]="archive without raw path";
    expect(vault.clearLegacyCache({},scope),Status::Success,"archive cleanup does not require a raw path");
    expect(vault.clearLegacyCache(path,{}),Status::InvalidArgument,"cleanup requires a valid scope");
}
void sealedLegacyCache() {
    QTemporaryDir folder;require(folder.isValid(),"cache directory");
    Store store;ConnectionCredentialVault vault(store);const auto scope=newScope();const auto path=folder.filePath("client-data.json");
    const QByteArray original=R"({"cookies":[{"value":"fixture old cookie"}],"device_id":"legacy device"})";
    write(path,original);store.writeStatus=Status::PermissionDenied;
    expect(vault.quarantine(path,scope),Status::PermissionDenied,"sealing failure reported");require(bytes(path)==original,"sealing failure retains cache");
    store.writeStatus=Status::Success;store.loseWrite=true;
    expect(vault.quarantine(path,scope),Status::Failed,"unverified cache copy rejected");require(bytes(path)==original,"unverified copy retains cache");store.loseWrite=false;
    store.afterWrite=[&]{write(path,"changed cookie");};
    expect(vault.quarantine(path,scope),Status::Cancelled,"concurrent cache replacement retained");require(bytes(path)=="changed cookie","new cache not deleted");store.afterWrite={};
    expect(vault.quarantine(path,scope),Status::Conflict,"different legacy backup not overwritten");
    write(path,original);expect(vault.quarantine(path,scope),Status::Success,"verified quarantine removes plaintext cache");
    require(!QFileInfo::exists(path) && store.values.value(ConnectionCredentialVault::legacyCacheKey(scope))==original,"cache sealed without assigning an account");
    ConnectionCredentials loaded;expect(vault.load(scope,profile(),loaded),Status::NotFound,"unbound cache never used as account credentials");
    write(path,QByteArray(CredentialStore::MaxBytes+1,'x'));
    expect(vault.quarantine(path,newScope()),Status::Limit,"oversized legacy cache retained");require(QFileInfo(path).size()==CredentialStore::MaxBytes+1,"oversized source untouched");
#ifdef Q_OS_UNIX
    const auto alias=folder.filePath("cache-link");require(QFile::link(path,alias),"fixture symbolic link");
    expect(vault.quarantine(alias,newScope()),Status::InvalidArgument,"cache symlinks rejected");require(QFileInfo::exists(path) && QFileInfo(alias).isSymLink(),"unowned target not modified");
#endif
}
}
int main(int argc,char **argv) {
    QCoreApplication app(argc,argv);
    try {
        temporaryStoragePreservesOriginals();
        isolatedIdentities();authenticationCacheIsSeparateAndScoped();authenticationCacheFailuresAndCorruption();verifiedMigration();interruptedMigration();migrationSaveFailure();corruptAndFailedOperations();unboundAndFutureLegacy();sealedLegacyCache();clearsOnlySelectedLegacyCache();
        std::cout<<"PASS: scoped credentials, verified migration, real file failure/retry and unbound cache quarantine\n";
        return 0;
    } catch(const std::exception &error) {std::cerr<<error.what()<<'\n';return 1;}
}
