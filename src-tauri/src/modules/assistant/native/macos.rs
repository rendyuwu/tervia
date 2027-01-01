use super::*;
use objc2::{
    define_class, msg_send,
    rc::{Allocated, Retained},
    runtime::{AnyClass, AnyObject, ProtocolObject},
    sel, DefinedClass, MainThreadOnly,
};
use objc2_app_kit::{
    NSBackingStoreType, NSButton, NSScrollView, NSSecureTextField, NSTextField, NSTextView, NSView,
    NSWindow, NSWindowDelegate, NSWindowStyleMask,
};
use objc2_foundation::{
    MainThreadMarker, NSNotification, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString,
};
use std::cell::RefCell;

struct Controls {
    fields: Vec<Retained<NSTextField>>,
    key: Retained<NSSecureTextField>,
    check: Retained<NSButton>,
    reply: RefCell<Option<oneshot::Sender<Answer>>>,
}
define_class!(
    #[unsafe(super=NSObject)]
    #[thread_kind=MainThreadOnly]
    #[ivars=Controls]
    struct Delegate;
    unsafe impl NSObjectProtocol for Delegate {}
    unsafe impl NSWindowDelegate for Delegate {
        #[unsafe(method(windowWillClose:))]
        fn closed(&self,_:&NSNotification){
            if let Some(reply) = self.ivars().reply.borrow_mut().take() {
                let _ = reply.send(Answer::default());
            }
        }
    }
    impl Delegate {
        #[unsafe(method(review:))]
        fn review(&self,button:&NSButton){
            let fields=self.ivars();
            let Some(reply)=fields.reply.borrow_mut().take() else{return;};
            let action=match button.tag(){1=>Action::Accept,2=>Action::List,3=>Action::More,_=>Action::Deny};
            let values=fields.fields.iter().map(|f|f.stringValue().to_string()).collect();
            let secret=Zeroizing::new(fields.key.stringValue().to_string());
            fields.key.setStringValue(&NSString::from_str(""));
            let _=reply.send(Answer{action,values,secret,checked:fields.check.state()==1});
        }
    }
);
struct Active {
    id: Uuid,
    window: Retained<NSWindow>,
    _delegate: Retained<Delegate>,
}
thread_local! {static ACTIVE:RefCell<Option<Active>>=const{RefCell::new(None)};}
fn rect(x: f64, y: f64, w: f64, h: f64) -> NSRect {
    NSRect::new(NSPoint::new(x, y), NSSize::new(w, h))
}

pub(super) fn dismiss(app: &AppHandle, id: Uuid) {
    let _ = app.run_on_main_thread(move || {
        ACTIVE.with(|cell| {
            if cell.borrow().as_ref().is_some_and(|a| a.id == id) {
                if let Some(a) = cell.take() {
                    a.window.setDelegate(None);
                    a.window.close();
                }
            }
        })
    });
}

// AppKit objects stay on the main thread. The window retains views, not its delegate.
pub(super) fn show(
    app: &AppHandle,
    id: Uuid,
    form: Form,
    tx: oneshot::Sender<Answer>,
) -> tauri::Result<()> {
    app.run_on_main_thread(move||unsafe{
        let Some(mtm)=MainThreadMarker::new() else{return;};
        if !current(id){return;}
        let window=NSWindow::initWithContentRect_styleMask_backing_defer(NSWindow::alloc(mtm),rect(0.,0.,600.,470.),NSWindowStyleMask::Titled|NSWindowStyleMask::Closable,NSBackingStoreType::Buffered,false);
        window.setReleasedWhenClosed(false);
        window.setTitle(&NSString::from_str(form.title));
        let Some(view)=window.contentView() else{return;};
        let check=NSButton::checkboxWithTitle_target_action(&NSString::from_str("I accept responsibility throughout this chat."),None,None,mtm);
        let key=NSSecureTextField::initWithFrame(NSSecureTextField::alloc(mtm),rect(205.,52.,375.,24.));
        let mut y=52.;
        if form.challenge {check.setFrame(rect(12.,y,570.,26.));view.addSubview(&check);y+=30.;}
        if form.configure {
            let label=NSTextField::labelWithString(&NSString::from_str("API key (masked)"),mtm);
            label.setFrame(rect(12.,y,180.,24.));view.addSubview(&label);view.addSubview(&key);y+=30.;
        }
        let mut fields=Vec::new();
        for f in form.fields.iter().rev(){
            let label=NSTextField::labelWithString(&NSString::from_str(f.name),mtm);
            label.setFrame(rect(12.,y,190.,24.));view.addSubview(&label);
            let frame=rect(205.,y,375.,24.);
            let field:Retained<NSTextField>=if f.choices.is_empty(){NSTextField::initWithFrame(NSTextField::alloc(mtm),frame)}else{
                // NSComboBox is an NSTextField with a selectable list and manual entry.
                let Some(class)=AnyClass::get(c"NSComboBox") else{return;};
                let obj:Allocated<NSTextField>=msg_send![class,alloc];
                let combo:Retained<NSTextField>=msg_send![obj,initWithFrame:frame];
                for item in &f.choices {let _:()=msg_send![&*combo,addItemWithObjectValue:&*NSString::from_str(item)];}
                combo
            };
            field.setStringValue(&NSString::from_str(&f.value));view.addSubview(&field);fields.push(field);y+=30.;
        }
        fields.reverse();
        let scroll=NSScrollView::initWithFrame(NSScrollView::alloc(mtm),rect(12.,y,574.,456.-y));
        scroll.setHasVerticalScroller(true);
        let text=NSTextView::initWithFrame(NSTextView::alloc(mtm),rect(0.,0.,548.,456.-y));
        text.setRichText(false);text.setEditable(false);text.setSelectable(true);text.setVerticallyResizable(true);
        text.setMaxSize(NSSize::new(548.,f64::MAX));text.setString(&NSString::from_str(&form.body));
        scroll.setDocumentView(Some(&text));view.addSubview(&scroll);
        if !form.images.0.is_empty(){
            let Some(data_class)=AnyClass::get(c"NSData") else{return;};
            let Some(image_class)=AnyClass::get(c"NSImage") else{return;};
            let Some(view_class)=AnyClass::get(c"NSImageView") else{return;};
            let gallery=NSScrollView::initWithFrame(NSScrollView::alloc(mtm),rect(12.,y,574.,185.));
            gallery.setHasHorizontalScroller(true);
            scroll.setFrame(rect(12.,y+188.,574.,268.-y));
            let strip=NSView::initWithFrame(NSView::alloc(mtm),rect(0.,0.,230.*form.images.0.len() as f64,158.));
            for (i,img) in form.images.0.iter().enumerate(){
                let data:Retained<AnyObject>=msg_send![data_class,dataWithBytes:img.preview.as_ptr().cast::<std::ffi::c_void>(),length:img.preview.len()];
                let obj:Allocated<AnyObject>=msg_send![image_class,alloc];
                let image:Option<Retained<AnyObject>>=msg_send![obj,initWithData:&*data];
                let Some(image)=image else{return;};
                let pic:Retained<NSView>=msg_send![view_class,imageViewWithImage:&*image];
                pic.setFrame(rect(i as f64*230.,0.,226.,158.));strip.addSubview(&pic);
            }
            gallery.setDocumentView(Some(&strip));view.addSubview(&gallery);
        }
        let this=Delegate::alloc(mtm).set_ivars(Controls{fields,key,check,reply:RefCell::new(Some(tx))});
        let delegate:Retained<Delegate>=msg_send![super(this),init];
        window.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        for (tag,title,x,width) in [(0,"Cancel",210.,90.),(1,form.accept,302.,286.),(2,"List models",8.,120.),(3,"More",130.,75.)]{
            if tag==2 && !form.configure || tag==3 && !form.more {continue;}
            let button=NSButton::buttonWithTitle_target_action(&NSString::from_str(title),Some(&delegate),Some(sel!(review:)),mtm);
            button.setFrame(rect(x,10.,width,32.));button.setTag(tag);
            if tag==0 {button.setKeyEquivalent(&NSString::from_str("\r"));}
            view.addSubview(&button);
        }
        window.center();window.makeKeyAndOrderFront(None);
        ACTIVE.with(|cell|{if let Some(old)=cell.replace(Some(Active{id,window,_delegate:delegate})){old.window.setDelegate(None);old.window.close();}});
    })
}
