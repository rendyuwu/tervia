use base64::{engine::general_purpose::STANDARD as B64, Engine};
use image::{
    codecs::{
        jpeg::JpegDecoder,
        png::{PngDecoder, PngEncoder},
    },
    DynamicImage, ImageDecoder, ImageEncoder, ImageFormat, Limits,
};
use serde::Serialize;
use std::{
    fs,
    io::{self, Cursor, Read, Write},
    path::PathBuf,
    sync::Arc,
};
use uuid::Uuid;

#[derive(Debug, Clone, Copy)]
pub(crate) enum ImageError {
    Invalid,
    Capacity,
}
use ImageError::*;
type Result<T> = std::result::Result<T, ImageError>;

pub(super) enum Input {
    Paste(Vec<String>),
    Files(Vec<PathBuf>),
}
#[derive(Clone, Default)]
pub(super) struct Draft(pub Vec<Arc<Frozen>>);
pub(crate) struct Frozen {
    pub id: Uuid,
    pub png64: String,
    pub preview: Vec<u8>,
    pub width: u32,
    pub height: u32,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Thumbnail {
    id: Uuid,
    #[serde(rename = "thumbnailPng64")]
    thumbnail: String,
}
fn reserve(budget: &mut Limits, n: usize) -> Result<()> {
    budget.reserve_usize(n).map_err(|_| Capacity)
}
fn source_budget(budget: &Limits, size: usize) -> Result<Limits> {
    let mut scratch = budget.clone();
    reserve(&mut scratch, size.checked_mul(3).ok_or(Capacity)?)?;
    Ok(scratch)
}
fn pixels(w: u32, h: u32) -> Result<usize> {
    (w as usize)
        .checked_mul(h as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or(Capacity)
}

struct Sink {
    bytes: Vec<u8>,
    left: usize,
}
impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.left = self
            .left
            .checked_sub(bytes.len())
            .ok_or(io::ErrorKind::OutOfMemory)?;
        self.bytes
            .try_reserve(bytes.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn encode(img: &DynamicImage, limit: usize) -> Result<Vec<u8>> {
    let mut sink = Sink {
        bytes: vec![],
        left: limit,
    };
    PngEncoder::new(&mut sink)
        .write_image(
            img.as_bytes(),
            img.width(),
            img.height(),
            img.color().into(),
        )
        .map_err(|_| Capacity)?;
    Ok(sink.bytes)
}
fn normalize(bytes: &[u8], mut budget: Limits) -> Result<Frozen> {
    let reader = Cursor::new(bytes);
    let mut decoder: Box<dyn ImageDecoder + '_> =
        match image::guess_format(bytes).map_err(|_| Invalid)? {
            ImageFormat::Png => {
                let d = PngDecoder::with_limits(reader, budget.clone()).map_err(|_| Invalid)?;
                if d.is_apng().map_err(|_| Invalid)? {
                    return Err(Invalid);
                }
                Box::new(d)
            }
            ImageFormat::Jpeg => Box::new(JpegDecoder::new(reader).map_err(|_| Invalid)?),
            _ => return Err(Invalid),
        };
    decoder.set_limits(budget.clone()).map_err(|_| Capacity)?;
    let (w, h) = decoder.dimensions();
    // Pixel plane, decoder scratch, orientation, RGBA conversion and PNG filtering.
    let plane = pixels(w, h)?.max(usize::try_from(decoder.total_bytes()).map_err(|_| Capacity)?);
    reserve(&mut budget, plane.checked_mul(5).ok_or(Capacity)?)?;
    let orientation = decoder.orientation().map_err(|_| Invalid)?;
    let mut img = DynamicImage::from_decoder(decoder).map_err(|_| Invalid)?;
    img.apply_orientation(orientation);
    freeze(DynamicImage::ImageRgba8(img.into_rgba8()), budget)
}

fn screen_budget(width: u16, height: u16, len: usize) -> Result<Limits> {
    let plane = pixels(width.into(), height.into())?;
    // Account for the copy, downscaled plane and PNG filtering before copying.
    let budget = source_budget(&Limits::default(), plane)?;
    if plane == 0 || plane != len {
        return Err(Invalid);
    }
    Ok(budget)
}

pub(crate) fn copy_screen(width: u16, height: u16, bytes: &[u8]) -> Result<Vec<u8>> {
    screen_budget(width, height, bytes.len())?;
    let mut copy = Vec::new();
    copy.try_reserve(bytes.len()).map_err(|_| Capacity)?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

pub(crate) fn screenshot(width: u16, height: u16, mut rgba: Vec<u8>) -> Result<Frozen> {
    const MAX_EDGE: u32 = 1568;
    let budget = screen_budget(width, height, rgba.len())?;
    for pixel in rgba.as_chunks_mut::<4>().0 {
        pixel[3] = 255;
    }
    let raw = image::RgbaImage::from_raw(width.into(), height.into(), rgba).ok_or(Invalid)?;
    let mut img = DynamicImage::ImageRgba8(raw);
    if img.width().max(img.height()) > MAX_EDGE {
        img = img.thumbnail(MAX_EDGE, MAX_EDGE);
    }
    freeze(img, budget)
}

fn freeze(img: DynamicImage, mut budget: Limits) -> Result<Frozen> {
    let width = img.width();
    let height = img.height();
    let preview_pixels = pixels(width.min(256), height.min(256))?;
    reserve(&mut budget, preview_pixels * 6)?;
    let preview = encode(
        &img.thumbnail(width.min(256), height.min(256)),
        preview_pixels * 2 + 4096,
    )?;
    reserve(&mut budget, preview.len() * 6)?;
    // Sink growth plus base64, structured user parts, serialized request and HTTP body.
    let limit = budget.max_alloc.ok_or(Capacity)? as usize / 10;
    let png = encode(&img, limit)?;
    Ok(Frozen {
        id: Uuid::new_v4(),
        png64: B64.encode(png),
        preview,
        width,
        height,
    })
}

pub(super) fn marked(image: &Frozen, points: &[(u32, u32)]) -> Result<Draft> {
    if points.is_empty() {
        return Ok(Draft::default());
    }
    let (width, height) = (image.width, image.height);
    if points.len() > 2 || points.iter().any(|&(x, y)| x >= width || y >= height) {
        return Err(Invalid);
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(width.min(256));
    limits.max_image_height = Some(height.min(256));
    let decoder =
        PngDecoder::with_limits(Cursor::new(&image.preview), limits).map_err(|_| Invalid)?;
    let mut preview = DynamicImage::from_decoder(decoder)
        .map_err(|_| Invalid)?
        .into_rgba8();
    let center = |p: u32, source: u32, dest: u32| {
        ((2 * u64::from(p) + 1) * u64::from(dest) / (2 * u64::from(source))) as u32
    };
    for (i, &(x, y)) in points.iter().enumerate() {
        let cx = center(x, width, preview.width());
        let cy = center(y, height, preview.height());
        // A cyan plus and pink X keep separate arms even at the same preview pixel.
        for y in cy.saturating_sub(9)..(cy + 10).min(preview.height()) {
            for x in cx.saturating_sub(9)..(cx + 10).min(preview.width()) {
                let (dx, dy) = (x.abs_diff(cx), y.abs_diff(cy));
                let (distance, color) = if i == 0 {
                    (dx.min(dy), [0, 255, 255, 255])
                } else {
                    (dx.abs_diff(dy), [255, 64, 192, 255])
                };
                if distance <= 3 {
                    let edge = distance > 1 || dx.max(dy) == 9;
                    preview.put_pixel(x, y, image::Rgba(if edge { [0, 0, 0, 255] } else { color }));
                }
            }
        }
    }
    let limit = pixels(preview.width(), preview.height())? * 2 + 4096;
    Ok(Draft(vec![Arc::new(Frozen {
        id: Uuid::new_v4(),
        png64: String::new(),
        preview: encode(&DynamicImage::ImageRgba8(preview), limit)?,
        width,
        height,
    })]))
}

impl Draft {
    pub fn matches(&self, ids: &[Uuid]) -> bool {
        self.0.iter().map(|v| v.id).eq(ids.iter().copied())
    }
    pub fn remove(&mut self, id: Uuid) -> Result<()> {
        let i = self.0.iter().position(|v| v.id == id).ok_or(Invalid)?;
        self.0.remove(i);
        Ok(())
    }
    pub fn thumbnails(&self) -> Vec<Thumbnail> {
        self.0
            .iter()
            .map(|v| Thumbnail {
                id: v.id,
                thumbnail: B64.encode(&v.preview),
            })
            .collect()
    }
    pub fn add(&mut self, input: Input) -> Result<()> {
        self.add_with_budget(input, Limits::default())
    }
    fn add_with_budget(&mut self, input: Input, mut budget: Limits) -> Result<()> {
        let account = |budget: &mut Limits, v: &Frozen| {
            reserve(
                budget,
                v.png64.len() * 6
                    + v.preview.len() * 8
                    + pixels(v.width.min(256), v.height.min(256))? * 3
                    + std::mem::size_of::<Frozen>(),
            )
        };
        for v in &self.0 {
            account(&mut budget, v)?;
        }
        let mut draft = Vec::new();
        let mut push = |bytes: &[u8], scratch: Limits, budget: &mut Limits| -> Result<()> {
            let v = normalize(bytes, scratch)?;
            account(budget, &v)?;
            draft.push(Arc::new(v));
            Ok(())
        };
        match input {
            Input::Paste(data) => {
                let total = data
                    .iter()
                    .try_fold(0usize, |n, s| n.checked_add(s.len()))
                    .ok_or(Capacity)?;
                for s in data {
                    let scratch = source_budget(&budget, total)?;
                    let bytes = B64.decode(s).map_err(|_| Invalid)?;
                    push(&bytes, scratch, &mut budget)?;
                }
            }
            Input::Files(paths) => {
                for p in paths {
                    if !fs::symlink_metadata(&p).map_err(|_| Invalid)?.is_file() {
                        return Err(Invalid);
                    }
                    let file = fs::File::open(p).map_err(|_| Invalid)?;
                    let meta = file.metadata().map_err(|_| Invalid)?;
                    if !meta.is_file() {
                        return Err(Invalid);
                    }
                    let size = usize::try_from(meta.len()).map_err(|_| Capacity)?;
                    if size == 0 {
                        return Err(Invalid);
                    }
                    let scratch = source_budget(&budget, size)?;
                    let mut bytes = Vec::with_capacity(size + 1);
                    file.take(meta.len() + 1)
                        .read_to_end(&mut bytes)
                        .map_err(|_| Invalid)?;
                    if bytes.len() != size {
                        return Err(Invalid);
                    }
                    push(&bytes, scratch, &mut budget)?;
                }
            }
        }
        if draft.is_empty() {
            return Err(Invalid);
        }
        self.0.extend(draft);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screenshot_preserves_rgb_and_forces_opaque_png_and_preview() {
        let bytes = [0, 0, 0, 0, 21, 42, 63, 127];
        let copy = copy_screen(2, 1, &bytes).unwrap();
        assert_eq!(copy, bytes);
        let shot = screenshot(2, 1, copy).unwrap();
        assert_eq!((shot.width, shot.height), (2, 1));
        for png in [B64.decode(shot.png64).unwrap(), shot.preview] {
            let img = image::load_from_memory(&png).unwrap().into_rgba8();
            assert_eq!(img.dimensions(), (2, 1));
            assert_eq!(img.into_raw(), [0, 0, 0, 255, 21, 42, 63, 255]);
        }
    }

    #[test]
    fn screenshot_scales_only_to_fit_the_longest_edge() {
        for (w, h, expected) in [
            (3136, 8, (1568, 4)),
            (8, 3136, (4, 1568)),
            (1568, 1, (1568, 1)),
        ] {
            let shot = screenshot(w, h, vec![0; usize::from(w) * usize::from(h) * 4]).unwrap();
            assert_eq!((shot.width, shot.height), expected);
            let img = image::load_from_memory(&B64.decode(shot.png64).unwrap())
                .unwrap()
                .into_rgba8();
            assert_eq!(img.dimensions(), expected);
            assert!(img.pixels().all(|p| p.0 == [0, 0, 0, 255]));
            let preview = image::load_from_memory(&shot.preview).unwrap();
            assert_eq!(preview.width().max(preview.height()), 256);
        }
    }

    #[test]
    fn marked_drag_scales_to_preview_edges_without_changing_the_screenshot() {
        let shot = screenshot(512, 256, vec![127; 512 * 256 * 4]).unwrap();
        let original = (shot.preview.clone(), shot.png64.clone());
        let draft = marked(&shot, &[(0, 0), (511, 255)]).unwrap();
        assert_eq!(draft.0.len(), 1);
        let card = &draft.0[0];
        assert!(card.png64.is_empty());
        assert_eq!((card.width, card.height), (512, 256));
        let preview = image::load_from_memory(&card.preview).unwrap().into_rgba8();
        assert_eq!(preview.dimensions(), (256, 128));
        assert_eq!(preview.get_pixel(0, 0).0, [0, 255, 255, 255]);
        assert_eq!(preview.get_pixel(6, 0).0, [0, 255, 255, 255]);
        assert_eq!(preview.get_pixel(6, 2).0, [0, 0, 0, 255]);
        assert_eq!(preview.get_pixel(255, 127).0, [255, 64, 192, 255]);
        assert_eq!(preview.get_pixel(249, 121).0, [255, 64, 192, 255]);
        assert_eq!(preview.get_pixel(249, 123).0, [0, 0, 0, 255]);
        assert_eq!(preview.get_pixel(128, 64).0, [127, 127, 127, 255]);
        assert_eq!((shot.preview, shot.png64), original);
    }

    #[test]
    fn marked_keeps_both_shapes_when_drag_points_share_a_preview_pixel() {
        let shot = screenshot(512, 64, vec![255; 512 * 64 * 4]).unwrap();
        let draft = marked(&shot, &[(510, 0), (511, 1)]).unwrap();
        let preview = image::load_from_memory(&draft.0[0].preview)
            .unwrap()
            .into_rgba8();
        assert_eq!(preview.get_pixel(249, 0).0, [0, 255, 255, 255]);
        assert_eq!(preview.get_pixel(249, 6).0, [255, 64, 192, 255]);
    }

    #[test]
    fn marked_omits_non_pointer_previews_and_rejects_invalid_points() {
        let mut shot = screenshot(32, 16, vec![0; 32 * 16 * 4]).unwrap();
        assert!(marked(&shot, &[]).unwrap().0.is_empty());
        let draft = marked(&shot, &[(0, 15)]).unwrap();
        let preview = image::load_from_memory(&draft.0[0].preview)
            .unwrap()
            .into_rgba8();
        assert_eq!(preview.get_pixel(0, 15).0, [0, 255, 255, 255]);
        assert!(marked(&shot, &[(32, 0)]).is_err());
        assert!(marked(&shot, &[(0, 0), (0, 16)]).is_err());
        assert!(marked(&shot, &[(0, 0), (1, 1), (2, 2)]).is_err());
        shot.preview.clear();
        assert!(marked(&shot, &[(0, 0)]).is_err());
    }

    #[test]
    fn screen_copy_and_encoding_reject_invalid_or_over_budget_planes() {
        for (w, h, len) in [(0, 1, 0), (1, 0, 0), (1, 1, 3), (1, 1, 5)] {
            let bytes = vec![0; len];
            assert!(matches!(copy_screen(w, h, &bytes), Err(Invalid)));
            assert!(matches!(screenshot(w, h, bytes), Err(Invalid)));
        }
        assert!(matches!(
            copy_screen(u16::MAX, u16::MAX, &[]),
            Err(Capacity)
        ));
        assert!(matches!(
            screenshot(u16::MAX, u16::MAX, vec![]),
            Err(Capacity)
        ));
    }

    #[test]
    fn retained_images_reduce_capacity_before_source_decode() {
        let png = encode(&DynamicImage::new_rgb8(1, 1), 4096).unwrap();
        let mut draft = Draft::default();
        draft.add(Input::Paste(vec![B64.encode(png)])).unwrap();
        let id = draft.0[0].id;
        let mut budget = Limits::default();
        budget.max_alloc = Some(4096);
        // Fits alone, but not alongside the retained image. Decoding would return Invalid.
        let input = || Input::Paste(vec!["!".repeat(1364)]);
        assert!(matches!(
            Draft::default().add_with_budget(input(), budget.clone()),
            Err(Invalid)
        ));
        assert!(matches!(
            draft.add_with_budget(input(), budget),
            Err(Capacity)
        ));
        assert!(draft.matches(&[id]));
    }

    #[test]
    fn image_cache_validation_and_order() {
        let mut files = vec![];
        for format in [image::ImageFormat::Png, image::ImageFormat::Jpeg] {
            let mut source = Cursor::new(Vec::new());
            image::DynamicImage::new_rgb8(300, 170)
                .write_to(&mut source, format)
                .unwrap();
            files.push(B64.encode(source.into_inner()));
        }
        let mut draft = Draft::default();
        draft.add(Input::Paste(files)).unwrap();
        let ids: Vec<_> = draft.0.iter().map(|i| i.id).collect();
        assert_eq!(ids.len(), 2);
        assert!(draft.matches(&ids));
        assert!(!draft.matches(&[ids[1], ids[0]]));
        assert!(!draft.matches(&[Uuid::new_v4()]));
        assert!(draft
            .0
            .iter()
            .all(|i| i.png64.starts_with("iVBOR") && !i.preview.is_empty()));
        assert!(draft
            .add(Input::Paste(vec![B64.encode(b"not an image")]))
            .is_err());
        assert!(draft.matches(&ids));
        assert!(draft.remove(ids[0]).is_ok());
        assert!(draft.remove(ids[0]).is_err());
        assert!(draft.matches(&[ids[1]]));
        assert!(pixels(u32::MAX, u32::MAX).is_err());
        assert!(reserve(&mut image::Limits::default(), usize::MAX).is_err());
    }
}
