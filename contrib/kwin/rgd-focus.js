// SPDX-License-Identifier: GPL-3.0-or-later
//
// rgd focus source: tells rgd which window has focus, by PID. rgd loads
// this script into KWin at startup and unloads it on exit. rgd accepts
// the call only from the connection that owns org.kde.KWin.

function report(window) {
  callDBus(
    "org.bbelna.Rgd1",
    "/org/bbelna/Rgd1/Focus",
    "org.bbelna.Rgd1.Focus",
    "Activated",
    window ? window.pid : 0
  );
}

workspace.windowActivated.connect(report);
report(workspace.activeWindow);
