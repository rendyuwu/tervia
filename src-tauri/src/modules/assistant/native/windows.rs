use super::*;
use std::{
    cell::Cell,
    ptr::{null, null_mut},
    sync::Mutex,
};
use tauri::Manager;
use windows_sys::Win32::{
    Foundation::HWND,
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{BST_CHECKED, EM_SETLIMITTEXT},
        WindowsAndMessaging::*,
    },
};

static ACTIVE: Mutex<Option<(Uuid, usize)>> = Mutex::new(None);
const KEY: i32 = 20;
const CHECK: i32 = 21;
const LIST: i32 = 22;
const MORE: i32 = 23;
const NEXT: i32 = 24;
const PICTURE: i32 = 25;
const FIELD: i32 = 30;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
unsafe fn text(hwnd: HWND) -> Zeroizing<String> {
    let n = GetWindowTextLengthW(hwnd).clamp(0, 65535) + 1;
    let mut bytes = Zeroizing::new(vec![0; n as usize]);
    let length = GetWindowTextW(hwnd, bytes.as_mut_ptr(), n).max(0) as usize;
    Zeroizing::new(String::from_utf16_lossy(&bytes[..length]))
}
struct State {
    form: Form,
    answer: Cell<Option<Answer>>,
    index: Cell<usize>,
    bitmap: Cell<isize>,
}
impl State {
    unsafe fn preview(&self, hwnd: HWND) -> bool {
        let Some(p) = self.form.images.0.get(self.index.get()) else {
            return false;
        };
        let Ok(img) = image::load_from_memory_with_format(&p.preview, image::ImageFormat::Png)
        else {
            return false;
        };
        let mut data = img.into_rgba8();
        let mut info: BITMAPINFO = std::mem::zeroed();
        info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = data.width() as i32;
        info.bmiHeader.biHeight = -(data.height() as i32);
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        for pixel in data.pixels_mut() {
            pixel.0.swap(0, 2);
            pixel.0[3] = 0;
        }
        let mut bits = null_mut();
        let bitmap = CreateDIBSection(null_mut(), &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if bitmap.is_null() || bits.is_null() {
            return false;
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), bits.cast(), data.len());
        let picture = GetDlgItem(hwnd, PICTURE);
        SendMessageW(
            picture,
            STM_SETIMAGE,
            IMAGE_BITMAP as usize,
            bitmap as isize,
        );
        let old = self.bitmap.replace(bitmap as isize);
        if old != 0 {
            DeleteObject(old as _);
        }
        SetWindowTextW(
            GetDlgItem(hwnd, NEXT),
            wide(&format!(
                "Image {} of {} ({} x {}) - Next",
                self.index.get() + 1,
                self.form.images.0.len(),
                p.width,
                p.height
            ))
            .as_ptr(),
        );
        true
    }
    unsafe fn controls(&self, hwnd: HWND) -> bool {
        let form = &self.form;
        SetWindowTextW(hwnd, wide(form.title).as_ptr());
        let mut ok = true;
        let mut add = |class: &str, name: &str, id: i32, style: u32, x, y, w, h| {
            let control = CreateWindowExW(
                0,
                wide(class).as_ptr(),
                wide(name).as_ptr(),
                style | WS_CHILD | WS_VISIBLE,
                x,
                y,
                w,
                h,
                hwnd,
                id as _,
                GetModuleHandleW(null()),
                null(),
            );
            ok &= !control.is_null();
            SendMessageW(
                control,
                WM_SETFONT,
                GetStockObject(DEFAULT_GUI_FONT) as usize,
                1,
            );
            control
        };
        let pictures = !form.images.0.is_empty();
        let body_height = if form.configure {
            137
        } else if pictures {
            132
        } else {
            285
        };
        let body = add(
            "EDIT",
            "",
            10,
            WS_TABSTOP
                | WS_BORDER
                | WS_VSCROLL
                | (ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL) as u32,
            12,
            10,
            552,
            body_height,
        );
        let body_text = wide(&form.body.replace('\n', "\r\n"));
        SendMessageW(body, EM_SETLIMITTEXT, body_text.len(), 0);
        if SetWindowTextW(body, body_text.as_ptr()) == 0 {
            return false;
        }
        let mut y = body_height + 18;
        if pictures {
            // SS_BITMAP is a static control style.
            add("STATIC", "", PICTURE, 14, 12, y, 256, 256);
            add("BUTTON", "Next", NEXT, WS_TABSTOP, 274, y, 290, 30);
            if !self.preview(hwnd) {
                return false;
            }
            y += 264;
        }
        for (i, field) in form.fields.iter().enumerate() {
            let id = FIELD + i as i32;
            add("STATIC", field.name, 0, 0, 12, y + 4, 202, 24);
            if field.choices.is_empty() {
                add(
                    "EDIT",
                    &field.value,
                    id,
                    WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
                    218,
                    y,
                    344,
                    24,
                );
            } else {
                let editable = field.name.starts_with("Model");
                let style = if editable {
                    CBS_DROPDOWN | CBS_AUTOHSCROLL
                } else {
                    CBS_DROPDOWNLIST
                };
                let combo = add(
                    "COMBOBOX",
                    "",
                    id,
                    WS_TABSTOP | WS_VSCROLL | style as u32,
                    218,
                    y,
                    344,
                    220,
                );
                for value in &field.choices {
                    if SendMessageW(combo, CB_ADDSTRING, 0, wide(value).as_ptr() as isize) < 0 {
                        return false;
                    }
                }
                if editable {
                    SetWindowTextW(combo, wide(&field.value).as_ptr());
                } else if let Some(n) = field.choices.iter().position(|v| v == &field.value) {
                    SendMessageW(combo, CB_SETCURSEL, n, 0);
                }
            }
            y += 32;
        }
        if form.configure {
            add("STATIC", "API key (masked)", 0, 0, 12, y + 4, 202, 24);
            add(
                "EDIT",
                "",
                KEY,
                WS_TABSTOP | WS_BORDER | (ES_AUTOHSCROLL | ES_PASSWORD) as u32,
                218,
                y,
                344,
                24,
            );
            y += 32;
            add("BUTTON", "List models", LIST, WS_TABSTOP, 12, y, 110, 28);
            if form.more {
                add("BUTTON", "More", MORE, WS_TABSTOP, 126, y, 70, 28);
            }
        }
        if form.challenge {
            add(
                "BUTTON",
                "I accept responsibility throughout this chat.",
                CHECK,
                WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                12,
                y,
                550,
                25,
            );
            y += 34;
        }
        add(
            "BUTTON",
            "Cancel",
            IDCANCEL,
            WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            210,
            y,
            90,
            30,
        );
        add("BUTTON", form.accept, IDOK, WS_TABSTOP, 306, y, 258, 30);
        SendMessageW(hwnd, DM_SETDEFID, IDCANCEL as usize, 0);
        ok
    }
}

// State lives on the window thread until WM_DESTROY and is accessed only on that thread.
unsafe extern "system" fn proc(hwnd: HWND, msg: u32, w: usize, l: isize) -> isize {
    if msg == WM_INITDIALOG {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, l);
        return 1;
    }
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const State;
    let Some(state) = ptr.as_ref() else { return 0 };
    match msg {
        WM_COMMAND => {
            let id = (w & 65535) as i32;
            let code = (w >> 16) as u32;
            if (FIELD..FIELD + 4).contains(&id)
                && matches!(code, CBN_SELCHANGE | CBN_EDITCHANGE | EN_CHANGE)
            {
                SendMessageW(GetDlgItem(hwnd, FIELD + 4), CB_SETCURSEL, 0, 0);
                return 1;
            }
            if code != BN_CLICKED {
                return 0;
            }
            let action = match id {
                IDOK => Action::Accept,
                IDCANCEL => Action::Deny,
                LIST => Action::List,
                MORE => Action::More,
                NEXT if !state.form.images.0.is_empty() => {
                    state
                        .index
                        .set((state.index.get() + 1) % state.form.images.0.len());
                    if !state.preview(hwnd) {
                        DestroyWindow(hwnd);
                    }
                    return 1;
                }
                _ => return 0,
            };
            let values = (0..state.form.fields.len())
                .map(|i| text(GetDlgItem(hwnd, FIELD + i as i32)).to_string())
                .collect();
            let secret = if state.form.configure {
                text(GetDlgItem(hwnd, KEY))
            } else {
                Zeroizing::default()
            };
            let checked = state.form.challenge
                && SendMessageW(GetDlgItem(hwnd, CHECK), BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
            state.answer.set(Some(Answer {
                action,
                values,
                secret,
                checked,
            }));
            DestroyWindow(hwnd);
            1
        }
        WM_CLOSE => {
            state.answer.set(Some(Answer::default()));
            DestroyWindow(hwnd);
            1
        }
        WM_DESTROY => {
            let mut active = ACTIVE.lock_or_recover();
            if active.is_some_and(|(_, handle)| handle == hwnd as usize) {
                *active = None;
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            PostQuitMessage(0);
            1
        }
        _ => 0,
    }
}
#[repr(C, align(4))]
struct Template {
    dialog: DLGTEMPLATE,
    empty_menu_class_title: [u16; 3],
}

pub(super) fn show(
    app: &AppHandle,
    id: Uuid,
    form: Form,
    tx: oneshot::Sender<Answer>,
) -> tauri::Result<()> {
    let owner = app
        .get_webview_window("main")
        .ok_or(tauri::Error::WindowNotFound)?
        .hwnd()?
        .0 as usize;
    // WM_DESTROY can post WM_QUIT before the pump starts. Never reuse that thread's queue.
    std::thread::Builder::new().spawn(move || unsafe {
        if !current(id) {
            return;
        }
        let template = Template {
            dialog: DLGTEMPLATE {
                style: WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_CENTER as u32,
                dwExtendedStyle: 0,
                cdit: 0,
                x: 0,
                y: 0,
                cx: 320,
                cy: 240,
            },
            empty_menu_class_title: [0; 3],
        };
        let state = State {
            form,
            answer: Cell::new(None),
            index: Cell::new(0),
            bitmap: Cell::new(0),
        };
        let hwnd = CreateDialogIndirectParamW(
            GetModuleHandleW(null()),
            &template.dialog,
            owner as HWND, // Stay above Tervia without disabling Exit or Stop.
            Some(proc),
            std::ptr::addr_of!(state) as isize,
        );
        if hwnd.is_null() {
            return;
        }
        let height = if state.form.images.0.is_empty() {
            466
        } else {
            514
        };
        SetWindowPos(
            hwnd,
            null_mut(),
            (GetSystemMetrics(SM_CXSCREEN) - 600).max(0) / 2,
            (GetSystemMetrics(SM_CYSCREEN) - height).max(0) / 2,
            600,
            height,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
        let ready = state.controls(hwnd) && {
            let mut active = ACTIVE.lock_or_recover();
            if current(id) {
                if let Some(old) = update_popup(&mut active, id, Some(hwnd as usize)) {
                    PostMessageW(old as HWND, WM_CLOSE, 0, 0);
                }
                true
            } else {
                false
            }
        };
        if ready {
            if current(id) {
                ShowWindow(hwnd, SW_SHOW);
                SetForegroundWindow(hwnd);
                SendMessageW(hwnd, WM_NEXTDLGCTL, GetDlgItem(hwnd, IDCANCEL) as usize, 1);
            } else {
                DestroyWindow(hwnd);
            }
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                if IsDialogMessageW(hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
        if IsWindow(hwnd) != 0 {
            DestroyWindow(hwnd);
        }
        if state.bitmap.get() != 0 {
            DeleteObject(state.bitmap.get() as _);
        }
        // Tear down the previous popup before its answer can open the next one.
        if let Some(answer) = state.answer.take() {
            let _ = tx.send(answer);
        }
    })?;
    Ok(())
}
pub(super) fn dismiss(_: &AppHandle, id: Uuid) {
    let mut active = ACTIVE.lock_or_recover();
    if let Some(hwnd) = update_popup(&mut active, id, None) {
        unsafe {
            PostMessageW(hwnd as HWND, WM_CLOSE, 0, 0);
        }
    }
}
