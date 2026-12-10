# UI/UX Specification

## Design system

- Neutral dark operational theme with accessible contrast.
- Typography: system UI or a single locally available sans-serif stack.
- Severity colors: informational blue, low green, medium amber, high orange, critical red.
- Spacing based on a 4-pixel grid.
- Reusable components: button, input, select, table, badge, alert, modal, drawer, card, and empty state.

## Information architecture

- Login
- Dashboard
- Assets
- Security Events
- Vulnerability Findings
- Scan Management
- Scan History
- Risk Analysis
- Reports
- Integrations
- Users and Roles
- Audit Logs
- Settings

## Required states

- Loading with stable layout and progress indication.
- Empty state with a clear next action.
- API error state with retry when appropriate.
- Permission-denied state.
- Validation errors attached to fields.
- Integration disconnected/degraded state.
- Demo data labeled `DEMO DATA`.

## Responsiveness

- Desktop-first operations layout.
- Tablet navigation collapse.
- Mobile single-column tables, drawers, and action menus.
- Focus-visible controls and keyboard navigation.
- No critical action available only through hover.
