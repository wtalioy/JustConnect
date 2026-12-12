#include "infrastructure/credentialstore/systemcredentialstore.h"
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QLibrary>
#include <QMutex>
#include <QSaveFile>
#include <QScopeGuard>
#include <QStandardPaths>

#undef signals
#include <gio/gio.h>

// libsecret is an optional runtime dependency: the store binds to libsecret-1.so.0 when present.
// The keyring is the only persistent credential store. When the system keyring is unavailable —
// libsecret missing, no secret service, or a transient failure — sign-in still works for the
// current session, with secrets held in process memory only and never written to a plain file.
// Records that must survive a restart (recovery journals) go through writePersistent(), the one
// path allowed to keep a 0600 file. A locked or policy-denied keyring is the exception: those
// states are temporary, and secrets must not be silently diverted to weaker storage that the
// keyring could no longer supersede. Files written by earlier releases stay readable until the
// keyring accepts the same key again. Payloads are base64 so embedded NUL bytes survive.
namespace {

// libsecret owns the schema, including its private, version-specific fields.
struct SecretSchema;
using SchemaFn = SecretSchema *(*)(const char *, int, ...);
using UnrefFn = void (*)(SecretSchema *);
using StoreFn = int (*)(const SecretSchema *, const char *, const char *, const char *, GCancellable *, GError **, ...);
using LookupFn = char *(*)(const SecretSchema *, GCancellable *, GError **, ...);
using ClearFn = int (*)(const SecretSchema *, GCancellable *, GError **, ...);
using QuarkFn = GQuark (*)();

// SecretError values (libsecret secret-types.h) mapped onto shared credential statuses.
constexpr int SecretErrorLocked = 2, SecretErrorNoSuchObject = 3, SecretErrorAlreadyExists = 4;

const char *const SecretLibrary = "libsecret-1.so.0";
const char *const SchemaName = "com.github.wtalioy.JustConnect.Credential";
const char *const SecretLabel = "JustConnect Saved Data";
const char *const ServiceAttribute = "JustConnect";
constexpr int SchemaNone = 0, AttributeString = 0; // libsecret secret-schema.h

class FileStore {
public:
    static QString path(const QString &key) {
        const auto directory = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
        return directory.isEmpty() ? QString() : directory + "/credentials/v1/" + key;
    }
    static CredentialResult read(const QString &key) {
        const auto file = path(key);
        if (file.isEmpty()) return {CredentialStatus::Unavailable, {}};
        QFile input(file);
        if (!input.open(QIODevice::ReadOnly)) return {CredentialStatus::NotFound, {}};
        return {CredentialStatus::Success, input.readAll()};
    }
    static CredentialResult write(const QString &key, const QByteArray &value) {
        const auto file = path(key);
        if (file.isEmpty()) return {CredentialStatus::Unavailable, {}};
        if (!QDir().mkpath(QFileInfo(file).absolutePath())) return {CredentialStatus::Failed, {}};
        QSaveFile output(file);
        if (!output.open(QIODevice::WriteOnly) || !output.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
            || output.write(value) != value.size() || !output.commit())
            return {QFile::exists(file) ? CredentialStatus::Failed : CredentialStatus::PermissionDenied, {}};
        return {CredentialStatus::Success, {}};
    }
    static bool remove(const QString &key) {
        const auto file = path(key);
        return !file.isEmpty() && QFile::exists(file) && QFile::remove(file);
    }
};

class Store final : public CredentialStore {
public:
    Store() {
        library.setFileName(SecretLibrary);
        library.setLoadHints(QLibrary::ResolveAllSymbolsHint);
        if (!library.load()) return;
        store = reinterpret_cast<StoreFn>(library.resolve("secret_password_store_sync"));
        lookup = reinterpret_cast<LookupFn>(library.resolve("secret_password_lookup_sync"));
        clear = reinterpret_cast<ClearFn>(library.resolve("secret_password_clear_sync"));
        const auto quark = reinterpret_cast<QuarkFn>(library.resolve("secret_error_get_quark"));
        const auto create = reinterpret_cast<SchemaFn>(library.resolve("secret_schema_new"));
        unref = reinterpret_cast<UnrefFn>(library.resolve("secret_schema_unref"));
        if (store && lookup && clear && quark && create && unref) {
            schema = create(SchemaName, SchemaNone, "service", AttributeString, "account", AttributeString,
                static_cast<const char *>(nullptr));
            secretDomain = quark();
        }
    }
    ~Store() override {
        if (schema) unref(schema);
    }
    CredentialResult read(const QString &key) override {
        if (!validKey(key)) return {CredentialStatus::InvalidArgument, {}};
        QMutexLocker guard(&mutex);
        if (!available()) return readLocal(key);
        GError *error = nullptr;
        const auto release = qScopeGuard([&] { g_clear_error(&error); });
        char *text = lookup(schema, nullptr, &error, "service", ServiceAttribute,
            "account", key.toUtf8().constData(), static_cast<const char *>(nullptr));
        if (text) {
            const auto encoded = QByteArray(text);
            g_free(text);
            if (!encoded.startsWith("b64:")) return {CredentialStatus::Failed, {}};
            session.remove(key); // The keyring is authoritative again.
            return {CredentialStatus::Success, QByteArray::fromBase64(encoded.mid(4))};
        }
        const auto mapped = mapError(error);
        // Refusing states pass the keyring's answer through; weaker copies stay
        // hidden while the keyring is locked or denies access.
        if (refused(mapped))
            return {mapped, {}, error ? qint64(error->code) : 0};
        return readLocal(key);
    }
    CredentialResult write(const QString &key, const QByteArray &value) override {
        return save(key, value, false);
    }
    CredentialResult writePersistent(const QString &key, const QByteArray &value) override {
        return save(key, value, true);
    }
    CredentialResult remove(const QString &key) override {
        if (!validKey(key)) return {CredentialStatus::InvalidArgument, {}};
        QMutexLocker guard(&mutex);
        if (!available()) return removeLocal(key);
        GError *error = nullptr;
        char *present = lookup(schema, nullptr, &error, "service", ServiceAttribute,
            "account", key.toUtf8().constData(), static_cast<const char *>(nullptr));
        if (present) {
            const auto release = qScopeGuard([&] { g_free(present); g_clear_error(&error); });
            GError *clearError = nullptr;
            const auto cleared = clear(schema, nullptr, &clearError, "service", ServiceAttribute,
                "account", key.toUtf8().constData(), static_cast<const char *>(nullptr));
            const auto releaseClear = qScopeGuard([&] { g_clear_error(&clearError); });
            if (!cleared) return {mapError(clearError), {}, clearError ? qint64(clearError->code) : 0};
            removeLocal(key);
            return {CredentialStatus::Success, {}};
        }
        const auto mapped = mapError(error);
        const auto release = qScopeGuard([&] { g_clear_error(&error); });
        if (refused(mapped)) return {mapped, {}, error ? qint64(error->code) : 0};
        return removeLocal(key);
    }
private:
    static bool refused(CredentialStatus status) {
        return status == CredentialStatus::Locked || status == CredentialStatus::Cancelled
            || status == CredentialStatus::PermissionDenied || status == CredentialStatus::Conflict;
    }
    CredentialResult readLocal(const QString &key) const {
        const auto cached = session.constFind(key);
        if (cached != session.constEnd()) return {CredentialStatus::Success, *cached, 0, true};
        return FileStore::read(key);
    }
    CredentialResult removeLocal(const QString &key) {
        const bool removed = session.remove(key) != 0;
        return {FileStore::remove(key) || removed ? CredentialStatus::Success : CredentialStatus::NotFound, {}};
    }
    CredentialResult save(const QString &key, const QByteArray &value, bool journal) {
        if (!validKey(key)) return {CredentialStatus::InvalidArgument, {}};
        if (value.size() > MaxBytes) return {CredentialStatus::Limit, {}};
        QMutexLocker guard(&mutex);
        if (available()) {
            const auto stored = keyringWrite(key, value);
            if (stored.succeeded()) removeLocal(key);
            if (stored.succeeded() || refused(stored.status)) return stored;
        }
        if (journal) return FileStore::write(key, value);
        session.insert(key, value);
        return {CredentialStatus::Success, {}, 0, true};
    }
    CredentialResult keyringWrite(const QString &key, const QByteArray &value) {
        GError *error = nullptr;
        const auto encoded = QByteArray("b64:" + value.toBase64());
        const auto stored = store(schema, nullptr, SecretLabel, encoded.constData(), nullptr, &error,
            "service", ServiceAttribute, "account", key.toUtf8().constData(), static_cast<const char *>(nullptr));
        const auto release = qScopeGuard([&] { g_clear_error(&error); });
        if (stored) return {CredentialStatus::Success, {}};
        const auto mapped = mapError(error);
        return {mapped, {}, error ? qint64(error->code) : 0};
    }
    bool available() const { return schema && secretDomain; }
    CredentialStatus mapError(const GError *error) const {
        if (!error) return CredentialStatus::NotFound;
        if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED)) return CredentialStatus::Cancelled;
        if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED)
            || g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED)
            || g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_AUTH_FAILED)) return CredentialStatus::PermissionDenied;
        if (error->domain == secretDomain) {
            switch (error->code) {
            case SecretErrorLocked: return CredentialStatus::Locked;
            case SecretErrorNoSuchObject: return CredentialStatus::NotFound;
            case SecretErrorAlreadyExists: return CredentialStatus::Conflict;
            default: return CredentialStatus::Failed;
            }
        }
        return CredentialStatus::Failed;
    }
    QMutex mutex;
    // Secrets from this session when the keyring could not store them; never
    // spilled to disk, never visible to other processes.
    QHash<QString, QByteArray> session;
    QLibrary library;
    StoreFn store = nullptr;
    LookupFn lookup = nullptr;
    ClearFn clear = nullptr;
    UnrefFn unref = nullptr;
    SecretSchema *schema = nullptr;
    GQuark secretDomain = 0;
};
}

std::unique_ptr<CredentialStore> createSystemCredentialStore() { return std::make_unique<Store>(); }
