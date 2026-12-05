//! Shared GPU textures are a Windows feature; elsewhere the display always
//! uses the CPU picture.

use eframe::egui;
use vc_core::GpuFrame;

pub struct GpuView;

impl GpuView {
    pub fn new() -> Self {
        GpuView
    }

    pub fn capable(&self) -> Option<bool> {
        Some(false)
    }

    pub fn failure(&self) -> Option<String> {
        None
    }

    pub fn probe(&self, _rect: egui::Rect) -> egui::Shape {
        egui::Shape::Noop
    }

    pub fn paint(&self, _rect: egui::Rect, _frame: GpuFrame) -> egui::Shape {
        egui::Shape::Noop
    }
}
