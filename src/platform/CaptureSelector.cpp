#include "platform/CaptureSelector.h"

#include "platform/Monitors.h"

#include <dwmapi.h>
#include <shellapi.h>
#include <shellscalingapi.h>
#include <wincodec.h>
#include <windowsx.h>
#include <wincrypt.h>
#include <wrl/client.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cwctype>
#include <filesystem>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "shcore.lib")
#pragma comment(lib, "windowscodecs.lib")

namespace fastrecord::platform {

namespace {

constexpr wchar_t kRegionPickerClass[] = L"FastRecord.CaptureRegionPicker";
using Microsoft::WRL::ComPtr;
constexpr UINT kIconPixels = 32;

std::wstring fileDescription(const std::wstring& path) {
    DWORD ignored = 0;
    const DWORD size = GetFileVersionInfoSizeW(path.c_str(), &ignored);
    if (size == 0) {
        return {};
    }
    std::vector<std::uint8_t> data(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, data.data())) {
        return {};
    }

    struct Translation {
        WORD language;
        WORD codePage;
    };
    Translation* translations = nullptr;
    UINT translationBytes = 0;
    if (!VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation",
            reinterpret_cast<void**>(&translations), &translationBytes) ||
        translationBytes < sizeof(Translation)) {
        return {};
    }

    wchar_t query[64]{};
    swprintf_s(query, L"\\StringFileInfo\\%04x%04x\\FileDescription",
        translations[0].language, translations[0].codePage);
    wchar_t* description = nullptr;
    UINT length = 0;
    if (!VerQueryValueW(data.data(), query, reinterpret_cast<void**>(&description), &length) ||
        description == nullptr || length <= 1) {
        return {};
    }
    std::wstring text(description);
    while (!text.empty() && std::iswspace(text.back())) {
        text.pop_back();
    }
    return text;
}

std::wstring processImagePath(HWND window) {
    DWORD processId = 0;
    GetWindowThreadProcessId(window, &processId);
    if (processId == 0) {
        return {};
    }
    const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (process == nullptr) {
        return {};
    }
    std::wstring path(MAX_PATH * 2, L'\0');
    DWORD length = static_cast<DWORD>(path.size());
    const BOOL ok = QueryFullProcessImageNameW(process, 0, path.data(), &length);
    CloseHandle(process);
    if (!ok) {
        return {};
    }
    path.resize(length);
    return path;
}

std::wstring friendlyAppName(const std::wstring& imagePath, const std::wstring& title) {
    if (imagePath.empty()) {
        return {};
    }
    const std::filesystem::path path(imagePath);
    // UWP apps are hosted by ApplicationFrameHost, whose description says nothing useful.
    if (_wcsicmp(path.filename().c_str(), L"ApplicationFrameHost.exe") == 0) {
        return title;
    }
    std::wstring description = fileDescription(imagePath);
    return description.empty() ? path.stem().wstring() : description;
}

HICON windowIcon(HWND window, const std::wstring& imagePath, bool& owned) {
    owned = false;
    const auto ask = [window](WPARAM kind) -> HICON {
        DWORD_PTR result = 0;
        if (SendMessageTimeoutW(window, WM_GETICON, kind, 0,
                SMTO_ABORTIFHUNG | SMTO_BLOCK, 60, &result) == 0) {
            return nullptr;
        }
        return reinterpret_cast<HICON>(result);
    };
    HICON icon = ask(ICON_BIG);
    if (icon == nullptr) {
        icon = reinterpret_cast<HICON>(GetClassLongPtrW(window, GCLP_HICON));
    }
    if (icon == nullptr) {
        icon = ask(ICON_SMALL2);
    }
    if (icon == nullptr) {
        icon = reinterpret_cast<HICON>(GetClassLongPtrW(window, GCLP_HICONSM));
    }
    if (icon == nullptr && !imagePath.empty() &&
        ExtractIconExW(imagePath.c_str(), 0, &icon, nullptr, 1) > 0 && icon != nullptr) {
        owned = true;
    }
    return icon;
}

std::wstring iconAsPngDataUrl(IWICImagingFactory* factory, HICON icon) {
    if (factory == nullptr || icon == nullptr) {
        return {};
    }

    ComPtr<IWICBitmap> bitmap;
    if (FAILED(factory->CreateBitmapFromHICON(icon, &bitmap))) {
        return {};
    }
    UINT width = 0;
    UINT height = 0;
    bitmap->GetSize(&width, &height);
    ComPtr<IWICBitmapSource> source = bitmap;
    if (width != kIconPixels || height != kIconPixels) {
        ComPtr<IWICBitmapScaler> scaler;
        if (FAILED(factory->CreateBitmapScaler(&scaler)) ||
            FAILED(scaler->Initialize(bitmap.Get(), kIconPixels, kIconPixels,
                WICBitmapInterpolationModeHighQualityCubic))) {
            return {};
        }
        source = scaler;
    }

    ComPtr<IStream> stream;
    ComPtr<IWICBitmapEncoder> encoder;
    ComPtr<IWICBitmapFrameEncode> frame;
    WICPixelFormatGUID format = GUID_WICPixelFormat32bppBGRA;
    if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) ||
        FAILED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) ||
        FAILED(encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache)) ||
        FAILED(encoder->CreateNewFrame(&frame, nullptr)) ||
        FAILED(frame->Initialize(nullptr)) ||
        FAILED(frame->SetSize(kIconPixels, kIconPixels)) ||
        FAILED(frame->SetPixelFormat(&format)) ||
        FAILED(frame->WriteSource(source.Get(), nullptr)) ||
        FAILED(frame->Commit()) ||
        FAILED(encoder->Commit())) {
        return {};
    }

    HGLOBAL memory = nullptr;
    STATSTG stat{};
    if (FAILED(GetHGlobalFromStream(stream.Get(), &memory)) ||
        FAILED(stream->Stat(&stat, STATFLAG_NONAME)) || stat.cbSize.QuadPart == 0) {
        return {};
    }
    const auto byteCount = static_cast<DWORD>(stat.cbSize.QuadPart);
    const auto* bytes = static_cast<const BYTE*>(GlobalLock(memory));
    if (bytes == nullptr) {
        return {};
    }
    const DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
    DWORD textLength = 0;
    std::wstring base64;
    if (CryptBinaryToStringW(bytes, byteCount, flags, nullptr, &textLength) && textLength > 0) {
        base64.resize(textLength);
        if (CryptBinaryToStringW(bytes, byteCount, flags, base64.data(), &textLength)) {
            base64.resize(textLength);
        } else {
            base64.clear();
        }
    }
    GlobalUnlock(memory);
    return base64.empty() ? std::wstring{} : L"data:image/png;base64," + base64;
}

struct Enumeration {
    HWND excluded{};
    std::vector<HWND> windows;
};

BOOL CALLBACK collectWindow(HWND window, LPARAM parameter) {
    auto& enumeration = *reinterpret_cast<Enumeration*>(parameter);
    if (isCaptureWindowCandidate(window, enumeration.excluded)) {
        enumeration.windows.push_back(window);
    }
    return TRUE;
}

// Everything the region overlay draws goes through a premultiplied BGRA bitmap
// pushed with UpdateLayeredWindow, so the screen stays visible (dimmed) while
// the selected area is shown untouched and the labels are fully opaque.
constexpr std::uint32_t premultiplied(int red, int green, int blue, int alpha) {
    const auto channel = [alpha](int value) {
        return static_cast<std::uint32_t>((value * alpha + 127) / 255);
    };
    return (static_cast<std::uint32_t>(alpha) << 24) | (channel(red) << 16) |
        (channel(green) << 8) | channel(blue);
}

constexpr std::uint32_t kOverlayDim = premultiplied(6, 7, 10, 163);
// Not fully transparent: the overlay must keep receiving the mouse there.
constexpr std::uint32_t kOverlayClear = premultiplied(0, 0, 0, 1);
constexpr std::uint32_t kPanelPixel = premultiplied(67, 67, 71, 255);
constexpr COLORREF kPanelText = RGB(255, 255, 255);
constexpr COLORREF kPanelSecondaryText = RGB(226, 226, 230);
constexpr std::uint32_t kPanelDividerPixel = premultiplied(142, 142, 148, 255);
constexpr COLORREF kSelectionError = RGB(255, 176, 102);
constexpr int kMinimumRegionSize = 16;

struct RegionPickerState;

// One selection shared by the overlays shown on each monitor.
struct RegionPickerSession {
    std::vector<std::unique_ptr<RegionPickerState>> overlays;
    RECT selected{};
    bool accepted{false};
    bool finished{false};
};

struct RegionPickerState {
    RegionPickerState() = default;
    RegionPickerState(const RegionPickerState&) = delete;
    RegionPickerState& operator=(const RegionPickerState&) = delete;
    ~RegionPickerState() {
        if (dc != nullptr) {
            SelectObject(dc, previousBitmap);
            DeleteDC(dc);
        }
        for (const HGDIOBJ object : {static_cast<HGDIOBJ>(bitmap), static_cast<HGDIOBJ>(textFont),
                 static_cast<HGDIOBJ>(strongFont)}) {
            if (object != nullptr) {
                DeleteObject(object);
            }
        }
        if (cursor != nullptr) {
            DestroyCursor(cursor);
        }
    }

    RegionPickerSession* session{};
    HWND overlay{};
    RECT monitorRect{};
    int width{};
    int height{};
    float scale{1.0F};
    HDC dc{};
    HBITMAP bitmap{};
    HGDIOBJ previousBitmap{};
    std::uint32_t* pixels{};
    HFONT textFont{};
    HFONT strongFont{};
    HCURSOR cursor{};
    // Area painted over the plain dimmed background by the last frame.
    RECT painted{};
    POINT start{};
    POINT current{};
    bool dragging{false};
    bool tooSmall{false};

    int scaled(float value) const { return static_cast<int>(std::lround(value * scale)); }
};

RECT normalizedRect(POINT first, POINT second) {
    return RECT{
        std::min(first.x, second.x),
        std::min(first.y, second.y),
        std::max(first.x, second.x),
        std::max(first.y, second.y),
    };
}

void fillOverlay(RegionPickerState& state, RECT area, std::uint32_t color) {
    const RECT bounds{0, 0, state.width, state.height};
    RECT visible{};
    if (!IntersectRect(&visible, &area, &bounds)) {
        return;
    }
    for (LONG y = visible.top; y < visible.bottom; ++y) {
        std::uint32_t* row = state.pixels + static_cast<std::size_t>(y) * state.width;
        std::fill(row + visible.left, row + visible.right, color);
    }
}

void markPainted(RegionPickerState& state, const RECT& area) {
    UnionRect(&state.painted, &state.painted, &area);
}

// Opaque rounded box with antialiased corners over whatever is underneath.
void drawPanel(RegionPickerState& state, const RECT& panel, float radius) {
    for (LONG y = std::max(panel.top, 0L); y < std::min<LONG>(panel.bottom, state.height); ++y) {
        for (LONG x = std::max(panel.left, 0L); x < std::min<LONG>(panel.right, state.width); ++x) {
            const float px = x + 0.5F;
            const float py = y + 0.5F;
            const float dx = std::max({panel.left + radius - px, px - (panel.right - radius), 0.0F});
            const float dy = std::max({panel.top + radius - py, py - (panel.bottom - radius), 0.0F});
            const float coverage = std::clamp(radius + 0.5F - std::hypot(dx, dy), 0.0F, 1.0F);
            if (coverage <= 0.0F) {
                continue;
            }
            std::uint32_t& pixel = state.pixels[static_cast<std::size_t>(y) * state.width + x];
            const auto blend = [&](int shift) {
                const float source = static_cast<float>((kPanelPixel >> shift) & 0xFFu);
                const float under = static_cast<float>((pixel >> shift) & 0xFFu);
                return static_cast<std::uint32_t>(
                    std::lround(source * coverage + under * (1.0F - coverage))) << shift;
            };
            pixel = blend(24) | blend(16) | blend(8) | blend(0);
        }
    }
    markPainted(state, panel);
}

SIZE measureText(RegionPickerState& state, HFONT font, const std::wstring& text) {
    SIZE size{};
    SelectObject(state.dc, font);
    GetTextExtentPoint32W(state.dc, text.c_str(), static_cast<int>(text.size()), &size);
    return size;
}

// GDI text clears the alpha of the pixels it touches, so it is put back after.
void drawPanelText(
    RegionPickerState& state, HFONT font, COLORREF color, RECT area, const std::wstring& text) {
    SelectObject(state.dc, font);
    SetBkMode(state.dc, TRANSPARENT);
    SetTextColor(state.dc, color);
    DrawTextW(state.dc, text.c_str(), static_cast<int>(text.size()), &area,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_NOCLIP);
    GdiFlush();
    const RECT bounds{0, 0, state.width, state.height};
    RECT visible{};
    if (!IntersectRect(&visible, &area, &bounds)) {
        return;
    }
    for (LONG y = visible.top; y < visible.bottom; ++y) {
        std::uint32_t* row = state.pixels + static_cast<std::size_t>(y) * state.width;
        for (LONG x = visible.left; x < visible.right; ++x) {
            row[x] |= 0xFF000000u;
        }
    }
}

// Returns the box it drew so callers can stack the next one.
RECT drawLabel(RegionPickerState& state, int left, int top, COLORREF color, const std::wstring& text) {
    const SIZE size = measureText(state, state.strongFont, text);
    const int horizontal = state.scaled(14);
    const int width = size.cx + 2 * horizontal;
    const int height = size.cy + 2 * state.scaled(8);
    left = std::clamp(left, 0, std::max(0, state.width - width));
    top = std::clamp(top, 0, std::max(0, state.height - height));
    const RECT panel{left, top, left + width, top + height};
    drawPanel(state, panel, static_cast<float>(state.scaled(10)));
    drawPanelText(state, state.strongFont, color,
        RECT{panel.left + horizontal, panel.top, panel.right - horizontal, panel.bottom}, text);
    return panel;
}

void drawInstruction(RegionPickerState& state, bool atTop) {
    const std::wstring instruction = L"Arraste para selecionar a região";
    const std::wstring cancel = L"ESC cancela";
    const SIZE instructionSize = measureText(state, state.strongFont, instruction);
    const SIZE cancelSize = measureText(state, state.textFont, cancel);
    const int padding = state.scaled(26);
    const int gap = state.scaled(18);
    const int divider = std::max(1, state.scaled(1));
    const int width = 2 * padding + instructionSize.cx + 2 * gap + divider + cancelSize.cx;
    const int height = state.scaled(60);
    const int left = (state.width - width) / 2;
    const int top = atTop ? state.scaled(48) : (state.height - height) / 2;
    const RECT panel{left, top, left + width, top + height};
    drawPanel(state, panel, static_cast<float>(state.scaled(14)));

    int x = left + padding;
    drawPanelText(state, state.strongFont, kPanelText,
        RECT{x, top, x + instructionSize.cx, top + height}, instruction);
    x += instructionSize.cx + gap;
    const int dividerInset = (height - state.scaled(24)) / 2;
    fillOverlay(state, RECT{x, top + dividerInset, x + divider, top + height - dividerInset},
        kPanelDividerPixel);
    x += divider + gap;
    drawPanelText(state, state.textFont, kPanelSecondaryText,
        RECT{x, top, x + cancelSize.cx, top + height}, cancel);
}

void renderOverlay(RegionPickerState& state, bool everything) {
    const RECT previous = everything ? RECT{0, 0, state.width, state.height} : state.painted;
    fillOverlay(state, previous, kOverlayDim);
    state.painted = RECT{};

    if (state.dragging || state.tooSmall) {
        const RECT selection = normalizedRect(state.start, state.current);
        const int border = std::max(2, state.scaled(2));
        RECT frame = selection;
        InflateRect(&frame, border, border);
        const COLORREF color = state.tooSmall ? kSelectionError : kPanelText;
        fillOverlay(state, frame,
            premultiplied(GetRValue(color), GetGValue(color), GetBValue(color), 255));
        fillOverlay(state, selection, kOverlayClear);
        markPainted(state, frame);

        const std::wstring size = std::to_wstring(selection.right - selection.left) + L" × " +
            std::to_wstring(selection.bottom - selection.top);
        const int gap = state.scaled(14);
        const int labelHeight =
            measureText(state, state.strongFont, size).cy + 2 * state.scaled(8);
        const bool fitsBelow = selection.bottom + gap + labelHeight <= state.height;
        const bool fitsAbove = selection.top - gap - labelHeight >= 0;
        if (state.tooSmall) {
            const std::wstring error = L"A região precisa ter pelo menos 16×16 pixels.";
            const int below = selection.bottom + gap;
            const int above = selection.top - gap - labelHeight;
            // One label on each side, or both stacked where there is room.
            const int errorTop = fitsBelow ? below : above;
            const int sizeTop = !fitsBelow ? above - gap / 2 - labelHeight
                : fitsAbove                ? above
                                           : below + labelHeight + gap / 2;
            drawLabel(state, selection.left, errorTop, kSelectionError, error);
            drawLabel(state, selection.left, sizeTop, kPanelText, size);
        } else {
            const int top = fitsBelow ? selection.bottom + gap
                : fitsAbove          ? selection.top - gap - labelHeight
                                     : selection.bottom - gap - labelHeight;
            drawLabel(state, selection.left + (fitsBelow || fitsAbove ? 0 : gap), top, kPanelText, size);
        }
        drawInstruction(state, true);
    } else {
        drawInstruction(state, false);
    }

    RECT dirty{};
    UnionRect(&dirty, &previous, &state.painted);
    const RECT bounds{0, 0, state.width, state.height};
    IntersectRect(&dirty, &dirty, &bounds);
    POINT position{state.monitorRect.left, state.monitorRect.top};
    POINT origin{};
    SIZE size{state.width, state.height};
    BLENDFUNCTION blend{AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};
    UPDATELAYEREDWINDOWINFO info{};
    info.cbSize = sizeof(info);
    info.pptDst = &position;
    info.psize = &size;
    info.hdcSrc = state.dc;
    info.pptSrc = &origin;
    info.pblend = &blend;
    info.dwFlags = ULW_ALPHA;
    info.prcDirty = everything ? nullptr : &dirty;
    UpdateLayeredWindowIndirect(state.overlay, &info);
}

// White cross with a dark outline: readable over any screen content.
HCURSOR createCrossCursor(float scale) {
    const int size = std::clamp(static_cast<int>(std::lround(28 * scale)), 28, 96);
    BITMAPINFO description{};
    description.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    description.bmiHeader.biWidth = size;
    description.bmiHeader.biHeight = -size;
    description.bmiHeader.biPlanes = 1;
    description.bmiHeader.biBitCount = 32;
    description.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    const HBITMAP color = CreateDIBSection(nullptr, &description, DIB_RGB_COLORS, &bits, nullptr, 0);
    const std::vector<std::uint8_t> maskBits(static_cast<std::size_t>((size + 15) / 16) * 2 * size, 0xFF);
    const HBITMAP mask = CreateBitmap(size, size, 1, 1, maskBits.data());
    HCURSOR cursor = nullptr;
    if (color != nullptr && bits != nullptr && mask != nullptr) {
        auto* pixels = static_cast<std::uint32_t*>(bits);
        const int center = size / 2;
        const int white = std::max(1, static_cast<int>(std::lround(scale)));
        const int dark = white + std::max(1, static_cast<int>(std::lround(1.5F * scale)));
        const int margin = std::max(1, size / 14);
        const auto arm = [&](int half, int inset, std::uint32_t value) {
            for (int along = inset; along < size - inset; ++along) {
                for (int across = center - half; across < center + half; ++across) {
                    pixels[along * size + across] = value;
                    pixels[across * size + along] = value;
                }
            }
        };
        std::fill(pixels, pixels + static_cast<std::size_t>(size) * size, 0u);
        arm(dark, 0, 0xFF14161Cu);
        arm(white, margin, 0xFFFFFFFFu);
        ICONINFO info{};
        info.fIcon = FALSE;
        info.xHotspot = static_cast<DWORD>(center);
        info.yHotspot = static_cast<DWORD>(center);
        info.hbmColor = color;
        info.hbmMask = mask;
        cursor = CreateIconIndirect(&info);
    }
    if (color != nullptr) {
        DeleteObject(color);
    }
    if (mask != nullptr) {
        DeleteObject(mask);
    }
    return cursor;
}

bool prepareOverlay(RegionPickerState& state, HMONITOR monitor) {
    state.width = state.monitorRect.right - state.monitorRect.left;
    state.height = state.monitorRect.bottom - state.monitorRect.top;
    UINT dpiX = USER_DEFAULT_SCREEN_DPI;
    UINT dpiY = USER_DEFAULT_SCREEN_DPI;
    if (SUCCEEDED(GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &dpiX, &dpiY))) {
        state.scale = static_cast<float>(dpiX) / USER_DEFAULT_SCREEN_DPI;
    }

    BITMAPINFO description{};
    description.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    description.bmiHeader.biWidth = state.width;
    description.bmiHeader.biHeight = -state.height;
    description.bmiHeader.biPlanes = 1;
    description.bmiHeader.biBitCount = 32;
    description.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    state.dc = CreateCompatibleDC(nullptr);
    state.bitmap = CreateDIBSection(nullptr, &description, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (state.dc == nullptr || state.bitmap == nullptr || bits == nullptr) {
        return false;
    }
    state.pixels = static_cast<std::uint32_t*>(bits);
    state.previousBitmap = SelectObject(state.dc, state.bitmap);

    // Grayscale antialiasing: ClearType would assume an opaque background.
    const auto font = [&state](int weight) {
        return CreateFontW(-state.scaled(20), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_SWISS,
            L"Segoe UI");
    };
    state.textFont = font(FW_NORMAL);
    state.strongFont = font(FW_SEMIBOLD);
    state.cursor = createCrossCursor(state.scale);
    return state.textFont != nullptr && state.strongFont != nullptr;
}

LRESULT CALLBACK regionPickerProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    auto* state = reinterpret_cast<RegionPickerState*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        state = static_cast<RegionPickerState*>(create->lpCreateParams);
        state->overlay = window;
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
    }

    switch (message) {
    case WM_LBUTTONDOWN:
        if (state != nullptr) {
            for (const auto& other : state->session->overlays) {
                if (other.get() != state && std::exchange(other->tooSmall, false)) {
                    renderOverlay(*other, false);
                }
            }
            state->start = POINT{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
            state->current = state->start;
            state->dragging = true;
            state->tooSmall = false;
            SetCapture(window);
            renderOverlay(*state, false);
        }
        return 0;
    case WM_MOUSEMOVE:
        if (state != nullptr && state->dragging) {
            state->current = POINT{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
            renderOverlay(*state, false);
        }
        return 0;
    case WM_LBUTTONUP:
        if (state != nullptr && state->dragging) {
            state->current = POINT{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
            state->dragging = false;
            ReleaseCapture();
            const RECT clientSelection = normalizedRect(state->start, state->current);
            if (clientSelection.right - clientSelection.left < kMinimumRegionSize ||
                clientSelection.bottom - clientSelection.top < kMinimumRegionSize) {
                state->tooSmall = true;
                renderOverlay(*state, false);
                return 0;
            }

            POINT topLeft{clientSelection.left, clientSelection.top};
            POINT bottomRight{clientSelection.right, clientSelection.bottom};
            ClientToScreen(window, &topLeft);
            ClientToScreen(window, &bottomRight);
            state->session->selected = RECT{topLeft.x, topLeft.y, bottomRight.x, bottomRight.y};
            state->session->accepted = true;
            state->session->finished = true;
        }
        return 0;
    case WM_RBUTTONDOWN:
    case WM_KEYDOWN:
        if (message == WM_RBUTTONDOWN || wParam == VK_ESCAPE) {
            if (state != nullptr) {
                state->dragging = false;
                state->session->finished = true;
            }
            ReleaseCapture();
        }
        return 0;
    case WM_SETCURSOR:
        SetCursor(state != nullptr && state->cursor != nullptr
                ? state->cursor
                : LoadCursorW(nullptr, IDC_CROSS));
        return TRUE;
    case WM_CLOSE:
    case WM_DISPLAYCHANGE:
        // The overlays no longer match the screens after a display change.
        if (state != nullptr) {
            state->session->finished = true;
        }
        return 0;
    default:
        return DefWindowProcW(window, message, wParam, lParam);
    }
}

bool registerPickerClass(const wchar_t* name, WNDPROC procedure, HBRUSH background) {
    WNDCLASSEXW windowClass{};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.hInstance = GetModuleHandleW(nullptr);
    windowClass.lpfnWndProc = procedure;
    windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = background;
    windowClass.lpszClassName = name;
    if (RegisterClassExW(&windowClass) != 0) {
        return true;
    }
    return GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
}

} // namespace

bool isCaptureWindowCandidate(HWND window, HWND excludedWindow) {
    if (window == nullptr || window == excludedWindow || !IsWindow(window) ||
        !IsWindowVisible(window) || GetWindow(window, GW_OWNER) != nullptr) {
        return false;
    }

    const LONG_PTR extendedStyle = GetWindowLongPtrW(window, GWL_EXSTYLE);
    if ((extendedStyle & WS_EX_TOOLWINDOW) != 0) {
        return false;
    }

    // Suspended UWP apps and windows on other virtual desktops are "visible" but cloaked.
    DWORD cloaked = 0;
    if (SUCCEEDED(DwmGetWindowAttribute(window, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) &&
        cloaked != 0) {
        return false;
    }

    return GetWindowTextLengthW(window) > 0;
}

std::vector<CaptureWindowInfo> listCaptureWindows(HWND excludedWindow) {
    Enumeration enumeration{excludedWindow, {}};
    EnumWindows(collectWindow, reinterpret_cast<LPARAM>(&enumeration));

    ComPtr<IWICImagingFactory> factory;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
            IID_PPV_ARGS(&factory)))) {
        factory.Reset();
    }

    std::vector<CaptureWindowInfo> windows;
    windows.reserve(enumeration.windows.size());
    for (const HWND window : enumeration.windows) {
        CaptureWindowInfo info;
        info.handle = window;
        const int titleLength = GetWindowTextLengthW(window);
        info.title.resize(static_cast<std::size_t>(titleLength) + 1);
        info.title.resize(static_cast<std::size_t>(
            GetWindowTextW(window, info.title.data(), titleLength + 1)));
        if (info.title.empty()) {
            continue;
        }
        info.minimized = IsIconic(window) != FALSE;

        const std::wstring imagePath = processImagePath(window);
        info.appName = friendlyAppName(imagePath, info.title);
        bool ownedIcon = false;
        const HICON icon = windowIcon(window, imagePath, ownedIcon);
        info.iconDataUrl = iconAsPngDataUrl(factory.Get(), icon);
        if (ownedIcon) {
            DestroyIcon(icon);
        }
        windows.push_back(std::move(info));
    }
    return windows;
}

bool chooseCaptureRegion(HWND owner, RECT& region) {
    if (!registerPickerClass(kRegionPickerClass, regionPickerProcedure,
            reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1))) {
        return false;
    }

    RegionPickerSession session;
    POINT cursor{};
    GetCursorPos(&cursor);
    HWND focused = nullptr;
    for (const auto& monitor : listMonitors()) {
        auto state = std::make_unique<RegionPickerState>();
        state->session = &session;
        state->monitorRect = monitor.bounds;
        if (!prepareOverlay(*state, monitor.handle)) {
            continue;
        }
        const HWND overlay = CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_LAYERED,
            kRegionPickerClass,
            L"Selecionar região · Fast Record",
            WS_POPUP,
            monitor.bounds.left,
            monitor.bounds.top,
            state->width,
            state->height,
            owner, nullptr, GetModuleHandleW(nullptr), state.get());
        if (overlay == nullptr) {
            continue;
        }
        if (focused == nullptr || PtInRect(&monitor.bounds, cursor)) {
            focused = overlay;
        }
        session.overlays.push_back(std::move(state));
    }
    if (session.overlays.empty()) {
        return false;
    }

    if (owner != nullptr) {
        EnableWindow(owner, FALSE);
    }
    for (const auto& state : session.overlays) {
        renderOverlay(*state, true);
        ShowWindow(state->overlay, SW_SHOWNOACTIVATE);
    }
    // One overlay takes the keyboard, so ESC works before any click.
    SetForegroundWindow(focused);
    SetFocus(focused);

    MSG message{};
    while (!session.finished) {
        const BOOL result = GetMessageW(&message, nullptr, 0, 0);
        if (result <= 0) {
            if (result == 0) {
                PostQuitMessage(static_cast<int>(message.wParam));
            }
            break;
        }
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }

    if (owner != nullptr) {
        EnableWindow(owner, TRUE);
    }
    for (const auto& state : session.overlays) {
        if (IsWindow(state->overlay)) {
            DestroyWindow(state->overlay);
        }
    }
    if (owner != nullptr && IsWindowVisible(owner)) {
        SetForegroundWindow(owner);
    }
    if (session.accepted) {
        region = session.selected;
    }
    return session.accepted;
}

} // namespace fastrecord::platform
