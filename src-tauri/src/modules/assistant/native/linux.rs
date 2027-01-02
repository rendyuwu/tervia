use super::*;
use gtk::{prelude::*, ResponseType};
use std::cell::RefCell;

thread_local! {static WINDOW:RefCell<Option<(Uuid,gtk::Dialog)>>=const{RefCell::new(None)};}

pub(super) fn dismiss(app: &AppHandle, id: Uuid) {
    let _ = app.run_on_main_thread(move || {
        WINDOW.with(|w| {
            let mut active = w.borrow_mut();
            if active.as_ref().is_some_and(|(token, _)| *token == id) {
                if let Some((_, dialog)) = active.take() {
                    dialog.close();
                }
            }
        })
    });
}

pub(super) fn show(
    app: &AppHandle,
    id: Uuid,
    form: Form,
    tx: oneshot::Sender<Answer>,
) -> tauri::Result<()> {
    app.run_on_main_thread(move || {
        if !current(id) {
            return;
        }
        let dialog = gtk::Dialog::new();
        dialog.set_title(form.title);
        // Only marked desktop previews omit the full attachment payload.
        let marked = form
            .images
            .0
            .first()
            .is_some_and(|image| image.png64.is_empty());
        if marked {
            dialog.set_default_size(650, 620);
        } else {
            dialog.set_default_size(570, 460);
        }
        let area = dialog.content_area();
        area.set_border_width(12);
        area.set_spacing(6);
        let scroll = gtk::ScrolledWindow::new(gtk::Adjustment::NONE, gtk::Adjustment::NONE);
        scroll.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
        let review = gtk::Box::new(gtk::Orientation::Vertical, 8);
        let body = gtk::Label::new(Some(&form.body));
        body.set_xalign(0.0);
        body.set_selectable(true);
        body.set_line_wrap(true);
        body.set_line_wrap_mode(gtk::pango::WrapMode::WordChar);
        body.set_max_width_chars(72);
        review.add(&body);
        area.pack_start(&scroll, true, true, 0);
        for (i, image) in form.images.0.iter().enumerate() {
            let Ok(pix) =
                gtk::gdk_pixbuf::Pixbuf::from_read(std::io::Cursor::new(image.preview.clone()))
            else {
                return;
            };
            let target = if marked { &area } else { &review };
            target.add(&gtk::Label::new(Some(&format!(
                "Image {}: {} x {}",
                i + 1,
                image.width,
                image.height
            ))));
            target.add(&gtk::Image::from_pixbuf(Some(&pix)));
        }
        scroll.add(&review);
        let mut fields = Vec::new();
        for field in form.fields {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            let label = gtk::Label::new(Some(field.name));
            label.set_width_chars(20);
            label.set_xalign(0.0);
            row.add(&label);
            let combo = if field.name.starts_with("Model") || field.choices.is_empty() {
                gtk::ComboBoxText::with_entry()
            } else {
                gtk::ComboBoxText::new()
            };
            for value in field.choices {
                combo.append(Some(&value), &value);
            }
            if let Some(entry) = combo.child().and_then(|w| w.downcast::<gtk::Entry>().ok()) {
                entry.set_text(&field.value);
            } else {
                combo.set_active_id(Some(&field.value));
            }
            label.set_mnemonic_widget(Some(&combo));
            row.pack_start(&combo, true, true, 0);
            area.pack_start(&row, false, false, 0);
            fields.push(combo);
        }
        let key = gtk::Entry::new();
        key.set_visibility(false);
        key.set_placeholder_text(Some("API key (masked)"));
        if form.configure {
            area.pack_start(&key, false, false, 0);
            dialog.add_button("List models", ResponseType::Other(1));
            if form.more {
                dialog.add_button("More", ResponseType::Other(2));
            }
            if let Some(effort) = fields.get(4) {
                for combo in fields.iter().take(4) {
                    let effort = effort.clone();
                    combo.connect_changed(move |_| {
                        effort.set_active_id(Some(DEFAULT));
                    });
                }
            }
        }
        let check = gtk::CheckButton::with_label("I accept responsibility throughout this chat.");
        if form.challenge {
            area.pack_start(&check, false, false, 0);
        }
        dialog
            .add_button("Cancel", ResponseType::Cancel)
            .grab_focus();
        dialog.add_button(form.accept, ResponseType::Accept);
        dialog.set_default_response(ResponseType::Cancel);
        let tx = RefCell::new(Some(tx));
        dialog.connect_response(move |d, code| {
            let Some(tx) = tx.borrow_mut().take() else {
                return;
            };
            let action = match code {
                ResponseType::Accept => Action::Accept,
                ResponseType::Other(1) => Action::List,
                ResponseType::Other(2) => Action::More,
                _ => Action::Deny,
            };
            let answer = Answer {
                action,
                values: fields
                    .iter()
                    .map(|v| v.active_text().unwrap_or_default().to_string())
                    .collect(),
                secret: Zeroizing::new(key.text().to_string()),
                checked: check.is_active(),
            };
            key.set_text("");
            d.hide();
            let _ = tx.send(answer);
        });
        dialog.show_all();
        WINDOW.with(|w| {
            if let Some((_, old)) = w.replace(Some((id, dialog))) {
                old.close();
            }
        });
    })
}
