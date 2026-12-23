#pragma once

#include <Windows.h>
#include <Unknwn.h>
#include <WebView2.h>
#include <wrl.h>

#include <functional>
#include <string>
#include <vector>

namespace fastrecord::ui {

class WebViewHost final {
public:
    using MessageCallback = std::function<void(const std::wstring&)>;
    using ReadyCallback = std::function<void(bool)>;
    using FilesCallback = std::function<void(const std::vector<std::wstring>&)>;

    WebViewHost() = default;
    WebViewHost(const WebViewHost&) = delete;
    WebViewHost& operator=(const WebViewHost&) = delete;
    ~WebViewHost();

    bool initialize(
        HWND owner,
        std::wstring html,
        MessageCallback messageCallback,
        FilesCallback filesCallback,
        ReadyCallback readyCallback);
    void resize();
    // Physical pixels per CSS pixel, so the page always sees the same layout size.
    void setScale(double scale);
    void executeScript(const std::wstring& script);
    void close();

private:
    static LRESULT CALLBACK fileDropProcedure(
        HWND hwnd,
        UINT message,
        WPARAM wParam,
        LPARAM lParam,
        UINT_PTR subclassId,
        DWORD_PTR referenceData);
    static BOOL CALLBACK configureFileDropWindow(HWND hwnd, LPARAM referenceData);
    static BOOL CALLBACK removeFileDropWindow(HWND hwnd, LPARAM referenceData);

    HWND m_owner{nullptr};
    std::wstring m_html;
    MessageCallback m_messageCallback;
    FilesCallback m_filesCallback;
    ReadyCallback m_readyCallback;
    Microsoft::WRL::ComPtr<ICoreWebView2Controller> m_controller;
    Microsoft::WRL::ComPtr<ICoreWebView2> m_webView;
    EventRegistrationToken m_messageToken{};
    bool m_messageHandlerRegistered{false};
    double m_scale{1.0};
};

} // namespace fastrecord::ui
