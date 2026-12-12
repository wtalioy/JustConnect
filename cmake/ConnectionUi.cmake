include_guard(GLOBAL)

add_library(justconnect_appearance OBJECT
    "${REPO}/resource.qrc"
    "${REPO}/presentation/appearance/applicationappearance.cpp"
    "${REPO}/presentation/presentationhelpers.cpp")
set_target_properties(justconnect_appearance PROPERTIES AUTOMOC ON AUTOUIC OFF AUTORCC ON)
target_include_directories(justconnect_appearance PUBLIC "${REPO}")
target_link_libraries(justconnect_appearance PUBLIC Qt6::Widgets)
if(APPLE)
    target_sources(justconnect_appearance PRIVATE "${REPO}/presentation/appearance/macos/windowappearance.mm")
    set_target_properties(justconnect_appearance PROPERTIES OBJCXX_STANDARD 17 OBJCXX_STANDARD_REQUIRED ON)
    target_link_libraries(justconnect_appearance PUBLIC "-framework AppKit")
endif()

function(justconnect_add_connection_ui TARGET)
    target_sources(${TARGET} PRIVATE
        "${REPO}/presentation/dialogs/networkpolicywindow.cpp"
        "${REPO}/infrastructure/settings/credentialaccess.cpp"
        "${REPO}/presentation/coordinators/authdialogcoordinator.cpp"
        "${REPO}/presentation/coordinators/authenticationcachecoordinator.cpp"
        "${REPO}/presentation/coordinators/connectionuicontroller.cpp"
        "${REPO}/presentation/coordinators/controllerselectioncoordinator.cpp"
        "${REPO}/presentation/dialogs/controllerselectiondialog.cpp"
        "${REPO}/infrastructure/settings/savedconnectionstore.cpp"
        "${REPO}/presentation/dialogs/settingwindow/settingwindow.cpp"
        "${REPO}/presentation/widgets/serversettingswidget.cpp"
        "${REPO}/presentation/widgets/applicationpreferenceswidget.cpp"
        "${REPO}/presentation/i18n/applicationlanguage.cpp"
        "${REPO}/infrastructure/storage/applicationpaths.cpp"
        "${REPO}/presentation/dialogs/graphcaptchawindow/graphcaptchawindow.cpp"
        "${REPO}/presentation/dialogs/graphcaptchawindow/captchacanvas.cpp"
        "${REPO}/presentation/dialogs/ssologinwebview/ssologinwebview.cpp"
        "${REPO}/presentation/dialogs/loginwindow/loginwindow.cpp")
endfunction()
