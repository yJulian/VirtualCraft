//! The host's copy of the guest picture, updated incrementally: display
//! adapters write rows into it and learn which rectangle actually changed.

use vc_core::Rect;

/// RGBA picture (stride = width × 4).
#[derive(Default)]
pub struct Screen {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Accumulates the bounding box of changed pixels.
#[derive(Default)]
pub struct Damage {
    rect: Rect,
}

impl Damage {
    pub fn add(&mut self, r: Rect) {
        self.rect = self.rect.union(&r);
    }

    pub fn into_rect(self) -> Option<Rect> {
        (!self.rect.is_empty()).then_some(self.rect)
    }
}

impl Screen {
    /// Adopts a new size (cleared to black); returns true if it changed.
    pub fn resize(&mut self, width: u32, height: u32) -> bool {
        if (self.width, self.height) == (width, height) {
            return false;
        }
        self.width = width;
        self.height = height;
        self.rgba = [0, 0, 0, 0xFF].repeat(width as usize * height as usize);
        true
    }

    /// Stores row `y`, noting the changed span in `damage`.
    pub fn write_row(&mut self, y: u32, row: &[u8], damage: &mut Damage) {
        let stride = self.width as usize * 4;
        let dst = &mut self.rgba[y as usize * stride..][..stride];
        let row = &row[..stride];
        if dst == row {
            return;
        }
        let differs = |i: &usize| dst[i * 4..i * 4 + 4] != row[i * 4..i * 4 + 4];
        let n = self.width as usize;
        let first = (0..n).find(differs).unwrap_or(0);
        let last = (first..n).rev().find(differs).unwrap_or(first);
        dst.copy_from_slice(row);
        damage.add(Rect { x: first as u32, y, w: (last - first + 1) as u32, h: 1 });
    }

    /// Replaces the whole picture; returns what changed.
    pub fn replace(&mut self, width: u32, height: u32, rgba: &[u8]) -> Option<Rect> {
        if self.resize(width, height) {
            let len = self.rgba.len();
            self.rgba.copy_from_slice(&rgba[..len]);
            return Some(Rect::full(width, height));
        }
        let mut damage = Damage::default();
        let stride = width as usize * 4;
        for y in 0..height {
            self.write_row(y, &rgba[y as usize * stride..][..stride], &mut damage);
        }
        damage.into_rect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damage_is_the_changed_box() {
        let mut s = Screen::default();
        let mut pic = vec![0u8; 4 * 3 * 4];
        assert_eq!(s.replace(4, 3, &pic), Some(Rect::full(4, 3)));
        assert_eq!(s.replace(4, 3, &pic), None);
        pic[(4 + 1) * 4] = 7; // (1, 1)
        pic[(2 * 4 + 2) * 4 + 3] = 7; // (2, 2)
        assert_eq!(s.replace(4, 3, &pic), Some(Rect { x: 1, y: 1, w: 2, h: 2 }));
        assert_eq!(s.rgba, pic);
    }
}
