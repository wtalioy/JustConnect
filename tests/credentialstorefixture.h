#pragma once
#include "application/credentialstore.h"
#include <QHash>
#include <functional>

// Injected application port; platform tests exercise the actual OS stores separately.
class MemoryCredentialStore final: public CredentialStore {
public:
    QHash<QString,QByteArray> values;
    QString deniedReadKey;
    std::function<void()> beforeRead;
    std::function<void(const QString &,const QByteArray &)> beforeWrite;
    CredentialStatus failure=CredentialStatus::Success;
    bool sessionOnly=false;
    CredentialResult read(const QString &key) override {
        if (beforeRead) beforeRead();
        if (key==deniedReadKey && !key.isEmpty()) return {CredentialStatus::PermissionDenied,{}};
        if (failure!=CredentialStatus::Success) return {failure,{}};
        return values.contains(key) ? CredentialResult{CredentialStatus::Success,values.value(key),0,sessionOnly} : CredentialResult{CredentialStatus::NotFound,{}};
    }
    CredentialResult write(const QString &key,const QByteArray &value) override {
        if(beforeWrite)beforeWrite(key,value);
        if (failure!=CredentialStatus::Success) return {failure,{}};
        values.insert(key,value);return {CredentialStatus::Success,{},0,sessionOnly};
    }
    CredentialResult remove(const QString &key) override {
        if (failure!=CredentialStatus::Success) return {failure,{}};
        values.remove(key);return {CredentialStatus::Success,{}};
    }
};
