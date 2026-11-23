//! Local SOCKS proxy picker — endpoints detected on loopback plus a custom
//! `host:port` entry, wrapped in a TUN via sing-box.

use ratatui::{
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
    Frame,
};

use crate::app::App;
use crate::ui::theme::{colors, styles, symbols};
use crate::ui::widgets::Card;

/// Render the SOCKS endpoint list (Step 1b — only reached from the
/// "local proxy" row in VPN selection).
pub fn render_proxy_selection(frame: &mut Frame, area: Rect, app: &App) {
    let card = Card::new(Span::styled(
        " Local proxy — pick a SOCKS5 endpoint ",
        styles::card_title(),
    ))
    .focused(true)
    .item_count(app.proxy_endpoints.len());
    frame.render_widget(card, area);

    let inner = Rect::new(
        area.x + 2,
        area.y + 1,
        area.width.saturating_sub(4),
        area.height.saturating_sub(2),
    );

    let mut y_offset = 0u16;
    if app.proxy_endpoints.is_empty() {
        let empty = Line::from(Span::styled(
            "No SOCKS5 listeners found on 127.0.0.1 — press c to enter one manually",
            Style::default().fg(colors::TEXT_SECONDARY),
        ));
        frame.render_widget(Paragraph::new(empty), inner);
        y_offset += 2;
    }

    for (i, endpoint) in app.proxy_endpoints.iter().enumerate() {
        if y_offset >= inner.height {
            break;
        }
        let is_selected = app.selected_proxy == Some(i);
        let prefix = if is_selected {
            format!("{} ", symbols::SELECTED)
        } else {
            "  ".to_string()
        };
        let name_style = if is_selected {
            styles::vpn_interface().add_modifier(Modifier::BOLD)
        } else {
            styles::unselected()
        };

        let label = endpoint
            .label
            .as_deref()
            .map(|l| format!("  ({l})"))
            .unwrap_or_default();
        let line = Line::from(vec![
            Span::styled(prefix, name_style),
            Span::styled(&endpoint.addr, name_style),
            Span::styled(label, Style::default().fg(colors::TEXT_SECONDARY)),
        ]);
        frame.render_widget(
            Paragraph::new(line),
            Rect::new(inner.x, inner.y + y_offset, inner.width, 1),
        );
        y_offset += 1;
    }

    // Footer hint for the custom path.
    let hint_y = area.y + area.height.saturating_sub(2);
    let hint = Line::from(vec![
        Span::styled("c", styles::help_key()),
        Span::styled(" custom host:port   ", styles::unselected()),
        Span::styled("r", styles::help_key()),
        Span::styled(" re-probe", styles::unselected()),
    ]);
    frame.render_widget(
        Paragraph::new(hint),
        Rect::new(area.x + 2, hint_y, area.width.saturating_sub(4), 1),
    );
}

/// Render the `host:port` text input.
pub fn render_proxy_input(frame: &mut Frame, area: Rect, app: &App) {
    let card = Card::new(Span::styled(
        " Custom SOCKS5 endpoint ",
        styles::card_title(),
    ))
    .focused(true);
    frame.render_widget(card, area);

    let inner = Rect::new(
        area.x + 2,
        area.y + 1,
        area.width.saturating_sub(4),
        area.height.saturating_sub(2),
    );

    let line = Line::from(vec![
        Span::styled("> ", styles::vpn_interface().add_modifier(Modifier::BOLD)),
        Span::styled(&app.proxy_input, Style::default().fg(colors::TEXT_PRIMARY)),
        Span::styled("▌", Style::default().fg(colors::TEXT_SECONDARY)),
    ]);
    frame.render_widget(Paragraph::new(line), inner);

    let hint = Line::from(Span::styled(
        "e.g. 127.0.0.1:1080",
        Style::default().fg(colors::TEXT_SECONDARY),
    ));
    frame.render_widget(
        Paragraph::new(hint),
        Rect::new(inner.x, inner.y + 2, inner.width, 1),
    );
}
