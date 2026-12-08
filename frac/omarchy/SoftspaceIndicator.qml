import QtQuick
import Quickshell
import Quickshell.Io

// Event-driven Krater / Ren Status Indicator for frac Quickshell (Pure-Softspace v2.0)
// Watches the live status JSON in /run/frac (or $XDG_RUNTIME_DIR) via FileView (`watchChanges: true`)
// with strictly zero polling timers.
Item {
  id: root

  readonly property string omarchyPath: Quickshell.env("OMARCHY_PATH")
  readonly property string runtimeDir: {
    const tmpfs = Quickshell.env("FRAC_ZERO_DISK_TMPFS")
    if (tmpfs && tmpfs.length > 0) return tmpfs
    const xdg = Quickshell.env("XDG_RUNTIME_DIR")
    if (xdg && xdg.length > 0) return xdg
    return "/run/frac"
  }
  readonly property string statePath: root.runtimeDir + "/frac-softspace-status.json"

  property string renShort: "unsealed"
  property int hilbertSites: 4096
  property bool maatZeroDrift: true
  property int diskBytesDelta: 0
  property string activeSkill: "base"
  property int snapshotIdx: 0

  implicitWidth: label.implicitWidth + 16
  implicitHeight: 24

  FileView {
    id: statusFile
    path: root.statePath
    watchChanges: true
    onFileChanged: reload()
    onLoaded: {
      try {
        const parsed = JSON.parse(text())
        if (parsed.merkle_root) {
          root.renShort = String(parsed.merkle_root).slice(0, 8)
        }
        if (parsed.restore_byte_delta !== undefined) {
          root.maatZeroDrift = (parsed.restore_byte_delta === 0)
        }
        if (parsed.disk_bytes_delta !== undefined) {
          root.diskBytesDelta = Number(parsed.disk_bytes_delta)
        } else if (parsed.external_disk_bytes_delta !== undefined) {
          root.diskBytesDelta = Number(parsed.external_disk_bytes_delta)
        }
        if (parsed.active_skill && String(parsed.active_skill).length > 0) {
          root.activeSkill = String(parsed.active_skill)
        }
        if (parsed.snapshot_idx !== undefined) {
          root.snapshotIdx = Number(parsed.snapshot_idx)
        } else if (parsed.snapshot_index !== undefined) {
          root.snapshotIdx = Number(parsed.snapshot_index)
        }
      } catch (e) {
      }
    }
  }

  Text {
    id: label
    anchors.centerIn: parent
    text: "krater:" + root.renShort
        + (root.maatZeroDrift ? " [maat:0]" : " [ba:delta]")
        + " disk:" + root.diskBytesDelta + "B"
        + " skill:" + root.activeSkill
        + " snap:" + root.snapshotIdx
    font.pixelSize: 12
  }
}
