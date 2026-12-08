use super::{EntryAction, Event, FileAction, Level, Workbench, exchange_menu};
use crate::{
    engine::Engine,
    model::Exchange,
    plugins::{Action, Change, Manager, MenuContext, Origin, PluginInfo, Surface},
};
use anyhow::Result;
use eframe::egui;
use std::sync::{Arc, Weak};

#[derive(Default)]
pub(super) struct State {
    url: String,
    search: String,
    pending: Option<Operation>,
    feedback: Option<(Level, String)>,
    confirm_remove: Option<u64>,
    clipboard: Option<(Weak<Engine>, Action, Vec<u8>)>,
}

#[derive(Clone, Copy)]
enum Operation {
    LoadFile,
    LoadUrl,
    Change(Change),
}

impl Operation {
    fn messages(self) -> (&'static str, &'static str) {
        match self {
            Self::LoadFile | Self::LoadUrl => ("Loading plugin…", "Plugin installed and disabled."),
            Self::Change(Change::Enable(true)) => ("Starting plugin…", "Plugin started."),
            Self::Change(Change::Enable(false)) => ("Disabling plugin…", "Plugin disabled."),
            Self::Change(Change::Scoped(_)) => ("Saving scope…", "Plugin scope saved."),
            Self::Change(Change::Reload) => ("Checking plugin source…", "Source checked."),
            Self::Change(Change::Remove) => ("Removing plugin…", "Plugin removed."),
        }
    }
}

impl Workbench {
    pub(super) fn plugins_page(&mut self, ui: &mut egui::Ui) {
        ui.heading("Plugins");
        let Some(manager) = self.engine.plugins().cloned() else {
            ui.label("Plugin configuration is unavailable.");
            return;
        };
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.strong("Install a Luau plugin");
            ui.add_enabled_ui(self.plugin_controls_enabled(), |ui| {
                self.plugin_install_controls(ui);
            });
            self.plugin_feedback(ui);
        });

        let plugins = manager.list();
        if plugins.is_empty() {
            ui.add_space(12.0);
            ui.strong("No plugins installed");
            ui.weak("Load a .luau file or HTTPS URL to add HTTP hooks and context menu actions.");
            return;
        }

        ui.add_space(12.0);
        let filter_changed = ui
            .horizontal_wrapped(|ui| {
                ui.strong(format!("Installed ({})", plugins.len()));
                let edited = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.plugins_view.search)
                            .hint_text("Filter by name or source")
                            .desired_width(210.0),
                    )
                    .changed();
                let cleared = !self.plugins_view.search.is_empty()
                    && ui.small_button("Clear filter").clicked();
                if cleared {
                    self.plugins_view.search.clear();
                }
                edited || cleared
            })
            .inner;
        ui.add_space(4.0);

        let query = self.plugins_view.search.trim().to_lowercase();
        let mut list = egui::ScrollArea::vertical()
            .id_salt("installed-plugins")
            .auto_shrink([false, false]);
        if filter_changed {
            list = list.vertical_scroll_offset(0.0);
        }
        list.show(ui, |ui| {
            let mut visible = false;
            for plugin in &plugins {
                let source = plugin.origin.to_string();
                if !query.is_empty()
                    && !plugin.manifest.name.to_lowercase().contains(&query)
                    && !source.to_lowercase().contains(&query)
                {
                    continue;
                }
                visible = true;
                match plugin_card(ui, plugin, &source, self.plugin_controls_enabled()) {
                    Some(Change::Remove) => self.plugins_view.confirm_remove = Some(plugin.id),
                    Some(change) => self.change_plugin(&manager, plugin.id, change),
                    None => {}
                }
                ui.add_space(6.0);
            }
            if !visible {
                ui.weak("No installed plugins match this filter.");
            }
        });

        if let Some(id) = self.plugins_view.confirm_remove {
            if let Some(plugin) = plugins.iter().find(|plugin| plugin.id == id) {
                self.confirm_plugin_removal(ui.ctx(), &manager, plugin);
            } else {
                self.plugins_view.confirm_remove = None;
            }
        }
    }

    fn plugin_controls_enabled(&self) -> bool {
        self.plugins_view.pending.is_none() && !self.file_dialog_open
    }

    fn plugin_install_controls(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            if ui.button("Load file…").clicked() {
                self.choose_file(ui.ctx(), FileAction::LoadPlugin);
            }
            ui.label("or");
            let input = ui.add(
                egui::TextEdit::singleline(&mut self.plugins_view.url)
                    .hint_text("https://example.com/plugin.luau")
                    .desired_width(310.0),
            );
            let url = self.plugins_view.url.trim();
            if ui
                .add_enabled(!url.is_empty(), egui::Button::new("Load URL"))
                .clicked()
                || (ui.is_enabled()
                    && !self.file_dialog_open
                    && !url.is_empty()
                    && input.lost_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                self.install_plugin(Origin::Url(url.into()));
            }
        });
    }

    fn plugin_feedback(&mut self, ui: &mut egui::Ui) {
        if let Some(operation) = self.plugins_view.pending {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(operation.messages().0);
            });
        } else if let Some((level, message)) = &self.plugins_view.feedback {
            let color = match level {
                Level::Info => ui.visuals().text_color(),
                Level::Error => ui.visuals().error_fg_color,
            };
            let dismissed = ui
                .horizontal_top(|ui| {
                    let dismissed = ui.small_button("Dismiss").clicked();
                    ui.add(
                        egui::Label::new(egui::RichText::new(message).color(color))
                            .wrap()
                            .selectable(true),
                    );
                    dismissed
                })
                .inner;
            if dismissed {
                self.plugins_view.feedback = None;
            }
        }
    }

    fn confirm_plugin_removal(
        &mut self,
        ctx: &egui::Context,
        manager: &Arc<Manager>,
        plugin: &PluginInfo,
    ) {
        let response = egui::Modal::new(egui::Id::new("remove-plugin")).show(ctx, |ui| {
            ui.set_max_width(360.0);
            ui.heading("Remove plugin?");
            ui.strong(&plugin.manifest.name);
            ui.label("This removes the installed copy and stops the plugin.");
            ui.horizontal(|ui| {
                (
                    ui.button("Cancel").clicked(),
                    ui.button("Remove plugin").clicked(),
                )
            })
            .inner
        });
        let (cancel, remove) = response.inner;
        if remove || cancel || response.should_close() {
            self.plugins_view.confirm_remove = None;
        }
        if remove {
            self.change_plugin(manager, plugin.id, Change::Remove);
        }
    }

    pub(super) fn install_plugin(&mut self, origin: Origin) {
        if let Some(manager) = self.engine.plugins().cloned() {
            let operation = match origin {
                Origin::File(_) => Operation::LoadFile,
                Origin::Url(_) => Operation::LoadUrl,
            };
            self.plugin_operation(operation, async move { manager.install(origin).await });
        }
    }

    fn change_plugin(&mut self, manager: &Arc<Manager>, id: u64, change: Change) {
        let manager = manager.clone();
        self.plugin_operation(Operation::Change(change), async move {
            manager.change(id, change).await
        });
    }

    fn plugin_operation(
        &mut self,
        operation: Operation,
        future: impl Future<Output = Result<()>> + Send + 'static,
    ) {
        if self.plugins_view.pending.is_some() {
            return;
        }
        self.plugins_view.pending = Some(operation);
        self.plugins_view.feedback = None;
        let tx = self.tx.clone();
        self.runtime.spawn(async move {
            let _ = tx.send(Event::PluginChanged(future.await));
        });
    }

    pub(super) fn plugin_changed(&mut self, result: Result<()>) {
        let Some(operation) = self.plugins_view.pending.take() else {
            return;
        };
        self.plugins_view.feedback = Some(match result {
            Ok(()) => {
                if matches!(operation, Operation::LoadUrl) {
                    self.plugins_view.url.clear();
                }
                (Level::Info, operation.messages().1.into())
            }
            Err(error) => {
                let message = crate::error::friendly(&error);
                self.alerts.push(Level::Error, "Plugins", message.clone());
                self.message = message.clone();
                (Level::Error, message)
            }
        });
    }

    pub(super) fn plugin_editor_menu(
        &self,
        editor: &egui::text_edit::TextEditOutput,
        export: bool,
        delete: Option<&str>,
        surface: Surface,
        snapshot: impl Fn() -> Result<Exchange>,
    ) -> Option<EntryAction> {
        let items = || {
            let Some(manager) = self.engine.plugins().filter(|manager| manager.has_menu()) else {
                return Vec::new();
            };
            let Ok(flow) = snapshot() else {
                return Vec::new();
            };
            MenuContext {
                manager,
                scope: &self.engine.settings().scope,
                surface,
                flow: &flow,
            }
            .actions()
        };
        exchange_menu(&editor.response, export, delete, Some(editor), Some(&items))
    }

    pub(super) fn invoke_plugin_menu(&self, action: Action, flow: Arc<Exchange>) {
        let Some(manager) = self.engine.plugins().cloned() else {
            return;
        };
        let tx = self.tx.clone();
        let engine = Arc::downgrade(&self.engine);
        let scope = self.engine.settings().scope;
        self.runtime.spawn(async move {
            if let Some(bytes) = manager.invoke_menu(action, flow, &scope).await {
                let _ = tx.send(Event::PluginClipboard(engine, action, bytes));
            }
        });
    }

    pub(super) fn plugin_clipboard(
        &mut self,
        engine: Weak<Engine>,
        action: Action,
        bytes: Vec<u8>,
    ) {
        self.plugins_view.clipboard = Some((engine, action, bytes));
    }

    pub(super) fn poll_plugin_clipboard(&mut self, ctx: &egui::Context) {
        let Some((engine, action, bytes)) = self.plugins_view.clipboard.take() else {
            return;
        };
        if !Weak::ptr_eq(&engine, &Arc::downgrade(&self.engine))
            || !self
                .engine
                .plugins()
                .is_some_and(|manager| manager.current(action))
        {
            return;
        }
        match String::from_utf8(bytes) {
            Ok(text) if !text.contains('\0') => ctx.copy_text(text),
            result => {
                let bytes = result.map_or_else(|error| error.into_bytes(), String::into_bytes);
                ctx.copy_text(super::hex(&bytes));
                self.notify("Plugins", "Copied binary HTTP data as hex.");
            }
        }
    }
}

fn plugin_card(
    ui: &mut egui::Ui,
    plugin: &PluginInfo,
    source: &str,
    controls_enabled: bool,
) -> Option<Change> {
    let mut change = None;
    ui.push_id(plugin.id, |ui| {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.strong(&plugin.manifest.name);
                if plugin.enabled {
                    ui.strong("Running");
                } else if plugin.failed {
                    ui.colored_label(ui.visuals().warn_fg_color, "Worker unavailable")
                        .on_hover_text("The worker is starting or has stopped. See Alerts for errors.");
                } else {
                    ui.weak("Disabled");
                }
            });

            ui.add_enabled_ui(controls_enabled, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if plugin.failed {
                        if ui.button("Retry").clicked() {
                            change = Some(Change::Enable(true));
                        }
                        if ui.button("Disable").clicked() {
                            change = Some(Change::Enable(false));
                        }
                    } else {
                        let mut enabled = plugin.enabled;
                        if ui.checkbox(&mut enabled, "Enabled").changed() {
                            change = Some(Change::Enable(enabled));
                        }
                    }
                    let mut scoped = plugin.scoped;
                    if ui.checkbox(&mut scoped, "In-scope only")
                        .on_hover_text("Only run this plugin for URLs matching Target scope.")
                        .changed()
                    {
                        change = Some(Change::Scoped(scoped));
                    }
                    if ui.button("Reload")
                        .on_hover_text("Check the original source for changes. Enable the plugin again after an update.")
                        .clicked()
                    {
                        change = Some(Change::Reload);
                    }
                    if ui.button("Remove…").clicked() {
                        change = Some(Change::Remove);
                    }
                });
            });

            egui::CollapsingHeader::new("Source and capabilities")
                .default_open(!plugin.enabled && !plugin.failed)
                .show(ui, |ui| {
                    let source_type = match plugin.origin {
                        Origin::File(_) => "Local file",
                        Origin::Url(_) => "HTTPS URL",
                    };
                    ui.label(egui::RichText::new(source_type).weak());
                    ui.add(egui::Label::new(source).wrap().selectable(true));
                    if !plugin.manifest.hooks.is_empty() {
                        let hooks: Vec<_> = plugin.manifest.hooks.iter().map(|hook| hook.name()).collect();
                        ui.label(format!("HTTP hooks · {}", hooks.join(", ")));
                    }
                    if !plugin.manifest.menu.is_empty() {
                        let actions: Vec<_> = plugin.manifest.menu.iter().map(|menu| menu.label.as_str()).collect();
                        ui.label(format!("Menu actions · {}", actions.join(", ")));
                    }
                });
        });
    });
    change
}
