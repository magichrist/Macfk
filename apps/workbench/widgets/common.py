"""Common widgets shared across workbench screens."""

from textual.widgets import Static


class HeaderBar(Static):
    """Top application bar showing the app name and the current view."""

    def __init__(self, state) -> None:
        super().__init__()
        self._state = state
        self.update("MacSOC Workbench")

    def on_mount(self) -> None:
        self.border_title = "MacSOC — Security Workbench"


class FooterBar(Static):
    """Bottom status bar showing the active view and key hints."""

    def __init__(self, state) -> None:
        super().__init__()
        self._state = state
        self._refresh()

    def _refresh(self) -> None:
        view = getattr(self._state, "current_view", "overview")
        busy = getattr(self._state, "launch_busy", False)
        status = " [RUNNING]" if busy else ""
        self.update(
            f"View: {view}{status}   |   1-7: views   /: search   ?: help   q: quit"
        )


class EmptyState(Static):
    """Shown when a list has no results; explains why instead of being blank."""

    def __init__(self, message: str = "No results match the current filters.") -> None:
        super().__init__(message, id="empty-state")
        self.display = False

    def show(self, message: str | None = None) -> None:
        if message is not None:
            self.update(message)
        self.display = True

    def hide(self) -> None:
        self.display = False


class KeyHint(Static):
    """A single keybinding hint rendered in the footer/help."""

    def __init__(self, key: str, action: str) -> None:
        super().__init__(f"{key:>4}  {action}")
        self.add_class("key-hint")


__all__ = ["EmptyState", "FooterBar", "HeaderBar", "KeyHint"]
