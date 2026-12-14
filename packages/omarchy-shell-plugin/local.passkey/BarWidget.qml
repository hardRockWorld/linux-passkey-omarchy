import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Omarchy Shell alternative to gnome-shell-extension-linux-passkey.
// Lives in the top bar and shows passkeyd status inside a native PopupCard.
//
// The details view is locked until `linux-passkey-ctl unlock` verifies the
// user with the fingerprint reader (or password). The unlock token is kept in
// this shell process memory only, is passed to the CLI as an argv item (never
// through a shell), and is revoked when the popup closes. Browser approval
// actions are intentionally reachable while locked: pressing Approve itself
// starts the daemon's fingerprint/polkit prompt.
BarWidget {
  id: root
  moduleName: "local.passkey"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  property bool popupOpen: false
  property bool serviceRunning: true
  property bool hasPendingRequest: false
  property string pendingKind: "get"
  property string pendingRpId: ""
  property string pendingUsername: ""
  property var pendingAccounts: []
  property int selectedAccountIdx: 0

  // Unlocked details (in-memory only; cleared on close and on timeout).
  property bool unlocked: false
  property bool unlockBusy: false
  property string unlockToken: ""
  property string unlockError: ""
  property int unlockSeconds: 120
  property int passkeyCount: 0
  property bool requireVerificationAlways: true
  property var recentActivity: []

  readonly property string runtimeDir: Quickshell.env("XDG_RUNTIME_DIR") || "/tmp"
  readonly property string statePath: runtimeDir + "/linux-passkey/state.json"
  readonly property string ctl: "linux-passkey-ctl"

  function close() {
    popupOpen = false
    relock()
  }

  function open() {
    popupOpen = true
    if (unlocked) refreshStatus()
  }

  // Neutralize any markup-shaped input from IPC/files before passing to
  // tooltips or shared sinks.
  function plainText(value, maxLen) {
    var limit = maxLen || 120
    var s = String(value === undefined || value === null ? "" : value)
    s = s.replace(/[\r\n\t]+/g, " ").replace(/[<>]/g, "")
    return s.length > limit ? s.slice(0, limit) : s
  }

  function readPending(data) {
    if (data && typeof data.pendingRequest === "object" && data.pendingRequest) {
      pendingKind = data.pendingRequest.kind === "create" ? "create" : "get"
      pendingRpId = plainText(data.pendingRequest.rpId, 128)
      pendingUsername = plainText(data.pendingRequest.username, 128)
      var accts = []
      if (Array.isArray(data.pendingRequest.accounts)) {
        for (var i = 0; i < Math.min(data.pendingRequest.accounts.length, 8); i++) {
          var a = data.pendingRequest.accounts[i]
          if (a && typeof a === "object") {
            accts.push({
              id: plainText(a.id, 96),
              label: plainText(a.username || a.displayName || "Account", 80)
            })
          }
        }
      }
      pendingAccounts = accts
      selectedAccountIdx = 0
    } else {
      pendingRpId = ""
      pendingUsername = ""
      pendingAccounts = []
    }
  }

  function applyStateJson(rawText) {
    if (!rawText || rawText.length > 65536) return
    try {
      var data = JSON.parse(rawText)
      if (typeof data.serviceRunning === "boolean") serviceRunning = data.serviceRunning
      if (typeof data.requireVerificationAlways === "boolean")
        requireVerificationAlways = data.requireVerificationAlways

      // The shared state file never carries site/account details while no
      // token is present; it only says that something is waiting.
      if (typeof data.hasPendingRequest === "boolean")
        hasPendingRequest = data.hasPendingRequest
      else
        hasPendingRequest = data.pendingRequest !== null && data.pendingRequest !== undefined
      if (data.pendingRequest && typeof data.pendingRequest === "object") {
        readPending(data)
      } else {
        pendingRpId = ""
        pendingUsername = ""
        pendingAccounts = []
      }
      if (hasPendingRequest) popupOpen = true
    } catch (e) {
      // Ignore malformed transient writes while passkeyd updates state.json
    }
  }

  function applyStatusJson(rawText) {
    if (!rawText || rawText.length > 65536) return
    try {
      var data = JSON.parse(rawText)
      if (typeof data.serviceRunning === "boolean") serviceRunning = data.serviceRunning
      if (typeof data.passkeyCount === "number" && data.passkeyCount >= 0 && data.passkeyCount < 10000)
        passkeyCount = Math.floor(data.passkeyCount)
      if (typeof data.requireVerificationAlways === "boolean")
        requireVerificationAlways = data.requireVerificationAlways
      if (typeof data.hasPendingRequest === "boolean") hasPendingRequest = data.hasPendingRequest
      readPending(data)
      if (Array.isArray(data.recent)) {
        var list = []
        for (var j = 0; j < Math.min(data.recent.length, 4); j++) {
          var item = data.recent[j]
          if (item && typeof item === "object") {
            list.push({
              rpId: plainText(item.rpId, 96),
              action: plainText(item.action, 32),
              time: plainText(item.time, 32)
            })
          }
        }
        recentActivity = list
      }
    } catch (e) {
      // Keep the last good snapshot.
    }
  }

  function refreshStatus() {
    if (!unlocked || unlockToken.length === 0 || statusProcess.running) return
    statusProcess.command = [ctl, "--token", unlockToken, "status"]
    statusProcess.running = true
  }

  function requestUnlock() {
    if (unlockBusy || !serviceRunning) return
    unlockBusy = true
    unlockError = ""
    unlockProcess.command = [ctl, "unlock"]
    unlockProcess.running = true
  }

  function relock() {
    autoLockTimer.stop()
    autoLockTimer.interval = unlockSeconds * 1000
    if (unlockToken.length > 0 && !lockProcess.running) {
      lockProcess.command = [ctl, "--token", unlockToken, "lock"]
      lockProcess.running = true
    }
    unlockToken = ""
    unlocked = false
    unlockBusy = false
    unlockError = ""
    passkeyCount = 0
    recentActivity = []
  }

  function toggleRequireAlways() {
    if (!unlocked) return
    var next = !requireVerificationAlways
    requireVerificationAlways = next
    actionProcess.command = [ctl, "--token", unlockToken, "set-require-uv", next ? "1" : "0"]
    actionProcess.running = true
  }

  function respondToPending(approved) {
    var reqAccount = (pendingAccounts.length > 0 && pendingAccounts[selectedAccountIdx])
      ? pendingAccounts[selectedAccountIdx].id
      : ""
    // argv, not a shell string: account ids come from daemon state.
    approvalProcess.command = approved
      ? [ctl, "approve", reqAccount]
      : [ctl, "deny"]
    approvalProcess.running = true
    hasPendingRequest = false
  }

  function lockNow() {
    relock()
  }

  function openManager() {
    close()
    if (root.bar) root.bar.run("passkeys")
  }

  FileView {
    id: stateFile
    path: root.statePath
    watchChanges: true
    printErrors: false
    onFileChanged: reload()
    onLoaded: root.applyStateJson(text())
  }

  Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  Timer {
    id: autoLockTimer
    interval: root.unlockSeconds * 1000
    repeat: false
    onTriggered: root.relock()
  }

  Process {
    id: unlockProcess
    running: false
    stdout: StdioCollector { id: unlockStdout; waitForEnd: true }
    onExited: function(exitCode) {
      root.unlockBusy = false
      var text = String(unlockStdout.text || "")
      try {
        var data = JSON.parse(text)
        if (data.ok === true && typeof data.token === "string" && data.token.length > 0) {
          root.unlockToken = data.token
          root.unlocked = true
          root.unlockError = ""
          root.unlockSeconds = Math.max(15, Math.min(900, Number(data.expiresIn) || 120))
          autoLockTimer.interval = root.unlockSeconds * 1000
          autoLockTimer.restart()
          root.refreshStatus()
        } else {
          root.unlockError = root.plainText(data.message || data.error || "", 120)
        }
      } catch (e) {
        root.unlockError = strings.t("unlock.failed")
      }
    }
  }

  Process {
    id: statusProcess
    running: false
    stdout: StdioCollector { id: statusStdout; waitForEnd: true }
    onExited: function(exitCode) {
      if (exitCode !== 0) return
      root.applyStatusJson(String(statusStdout.text || ""))
    }
  }

  Process {
    id: lockProcess
    running: false
  }

  Process {
    id: actionProcess
    running: false
    onExited: function(exitCode) { root.refreshStatus() }
  }

  Process {
    id: approvalProcess
    running: false
    onExited: function(exitCode) {
      if (root.unlocked) root.refreshStatus()
    }
  }

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.hasPendingRequest
      ? "\u{f0498}"
      : (root.unlocked ? "\u{f0306}" : "\u{f023}")
    active: root.hasPendingRequest
    tooltipText: root.hasPendingRequest
      ? (root.pendingRpId.length > 0
        ? strings.t("tooltip.pending").arg(root.plainText(root.pendingRpId, 80))
        : strings.t("tooltip.pendingLocked"))
      : (root.unlocked
        ? strings.t("tooltip.ready")
        : (root.serviceRunning ? strings.t("tooltip.locked") : strings.t("tooltip.offline")))
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton) {
        root.openManager()
      } else {
        if (root.popupOpen) root.close()
        else root.open()
      }
    }
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(320))
    contentHeight: popup.fittedContentHeight(column.implicitHeight)

    Column {
      id: column
      width: parent.width
      spacing: Style.space(10)

      Row {
        width: parent.width
        spacing: Style.space(8)

        Text {
          textFormat: Text.PlainText
          text: root.hasPendingRequest
            ? "\u{f0498}"
            : (root.unlocked ? "\u{f0306}" : "\u{f023}")
          color: root.hasPendingRequest ? Commons.Color.accent : Commons.Color.popups.text
          font.family: root.bar ? root.bar.fontFamily : Style.font.family
          font.pixelSize: Style.font.subtitle
          anchors.verticalCenter: parent.verticalCenter
        }

        Column {
          width: parent.width - Style.space(32)
          spacing: Style.space(2)

          Text {
            textFormat: Text.PlainText
            text: strings.t("title")
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.subtitle
            font.bold: true
            elide: Text.ElideRight
            width: parent.width
          }

          Text {
            textFormat: Text.PlainText
            text: root.hasPendingRequest
              ? strings.t("status.pending")
              : (root.serviceRunning
                ? (root.unlocked ? strings.t("status.unlocked") : strings.t("status.locked"))
                : strings.t("status.offline"))
            color: root.hasPendingRequest ? Commons.Color.accent : Commons.Color.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
            elide: Text.ElideRight
            width: parent.width
          }
        }
      }

      PanelSeparator {
        width: parent.width
      }

      // Active browser approval drawer (register or sign-in + account picker).
      // Reachable while locked on purpose: Approve itself triggers the
      // daemon's fingerprint/polkit prompt.
      Column {
        width: parent.width
        spacing: Style.space(8)
        visible: root.hasPendingRequest

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.WordWrap
          text: root.pendingRpId.length > 0
            ? (root.pendingKind === "create"
              ? strings.t("prompt.create").arg(root.pendingRpId)
              : strings.t("prompt.use").arg(root.pendingRpId))
            : strings.t("prompt.pendingLocked")
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.body
          font.bold: true
        }

        Text {
          textFormat: Text.PlainText
          visible: root.pendingUsername.length > 0 && root.pendingAccounts.length <= 1
          width: parent.width
          elide: Text.ElideRight
          text: strings.t("prompt.account").arg(root.pendingUsername)
          color: Commons.Color.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Column {
          width: parent.width
          spacing: Style.space(4)
          visible: root.pendingAccounts.length > 1

          Text {
            textFormat: Text.PlainText
            text: strings.t("prompt.chooseAccount")
            color: Commons.Color.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }

          Repeater {
            model: root.pendingAccounts
            delegate: Button {
              width: parent ? parent.width : Style.space(280)
              text: modelData.label
              bordered: true
              selected: index === root.selectedAccountIdx
              onClicked: root.selectedAccountIdx = index
            }
          }
        }

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.WordWrap
          text: strings.t("prompt.verifyHint")
          color: Commons.Color.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Row {
          width: parent.width
          spacing: Style.space(8)

          Button {
            width: (parent.width - Style.space(8)) * 0.62
            text: strings.t("action.approve")
            iconText: "\u{f0237}"
            selected: true
            onClicked: root.respondToPending(true)
          }

          Button {
            width: (parent.width - Style.space(8)) * 0.38
            text: strings.t("action.deny")
            bordered: true
            onClicked: root.respondToPending(false)
          }
        }
      }

      // Locked details view: the vault stays closed until fingerprint unlock.
      Column {
        width: parent.width
        spacing: Style.space(8)
        visible: !root.hasPendingRequest && !root.unlocked

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.WordWrap
          text: strings.t("locked.hint")
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.body
        }

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.WordWrap
          visible: root.unlockError.length > 0
          text: root.unlockError
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Button {
          width: parent.width
          text: root.unlockBusy
            ? strings.t("action.unlocking")
            : strings.t("action.unlock")
          iconText: "\u{f023}"
          selected: true
          enabled: root.serviceRunning && !root.unlockBusy
          onClicked: root.requestUnlock()
        }

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.WordWrap
          visible: root.serviceRunning
          text: strings.t("locked.autoLock").arg(root.unlockSeconds)
          color: Commons.Color.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.WordWrap
          visible: !root.serviceRunning
          text: strings.t("locked.offline")
          color: Commons.Color.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }
      }

      // Unlocked summary & quick controls
      Column {
        width: parent.width
        spacing: Style.space(8)
        visible: !root.hasPendingRequest && root.unlocked

        Text {
          textFormat: Text.PlainText
          text: strings.tn("stats.passkeys", root.passkeyCount).arg(Commons.I18n.formatNumber(root.passkeyCount))
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.body
        }

        Row {
          width: parent.width
          spacing: Style.space(8)

          Text {
            textFormat: Text.PlainText
            text: strings.t("action.requireAlways")
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
            width: parent.width - uvSwitch.width - Style.space(8)
            anchors.verticalCenter: parent.verticalCenter
            elide: Text.ElideRight
          }

          ToggleSwitch {
            id: uvSwitch
            checked: root.requireVerificationAlways
            onToggled: root.toggleRequireAlways()
          }
        }

        PanelSeparator {
          width: parent.width
        }

        Text {
          textFormat: Text.PlainText
          text: strings.t("recent.title")
          color: Commons.Color.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          font.bold: true
        }

        Text {
          textFormat: Text.PlainText
          visible: root.recentActivity.length === 0
          text: strings.t("recent.empty")
          color: Commons.Color.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Repeater {
          model: root.recentActivity
          delegate: Row {
            width: parent ? parent.width : Style.space(280)
            spacing: Style.space(6)

            Text {
              textFormat: Text.PlainText
              text: modelData.rpId
              color: Commons.Color.popups.text
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
              elide: Text.ElideRight
              width: parent.width - timeLabel.implicitWidth - Style.space(12)
            }

            Text {
              id: timeLabel
              textFormat: Text.PlainText
              text: modelData.time
              color: Commons.Color.muted
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
            }
          }
        }

        Row {
          width: parent.width
          spacing: Style.space(8)

          Button {
            width: (parent.width - Style.space(8)) * 0.38
            text: strings.t("action.lock")
            iconText: "\u{f023}"
            bordered: true
            onClicked: root.lockNow()
          }

          Button {
            width: (parent.width - Style.space(8)) * 0.62
            text: strings.t("action.openManager")
            iconText: "\u{f0565}"
            bordered: true
            onClicked: root.openManager()
          }
        }
      }
    }
  }
}
