#pragma once
#include <QDialogButtonBox>
#include <QEvent>
#include <functional>
#include <utility>

template<class Widget>
class LocalizedWidget final : public Widget {
public:
    using Widget::Widget;
    void setTranslation(std::function<void()> translate) { translation=std::move(translate);translation(); }
protected:
    void changeEvent(QEvent *event) override {
        Widget::changeEvent(event);
        if(event->type()==QEvent::LanguageChange && translation)translation();
    }
private:
    std::function<void()> translation;
};

// Apply action labels after Qt restores its standard button texts on a language change.
using LocalizedButtonBox = LocalizedWidget<QDialogButtonBox>;
