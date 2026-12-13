import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Omarchy Shell alternative to gnome-shell-extension-linux-passkey.
// Lives in the top bar, shows passkeyd status and pending browser requests
// inside a native theme-aware PopupCard, and delegates identity verification
// to omarchy.polkit (password or fingerprint).
BarWidget {
  id: root
  moduleName: "local.passkey"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  property bool popupOpen: false
  property bool serviceRunning: true
  property int passkeyCount: 4
  property bool requireVerificationAlways: true
  property bool hasPendingRequest: false
  property string pendingKind: "get"
  property string pendingRpId: ""
  property string pendingUsername: ""
  property var pendingAccounts: []
  property int selectedAccountIdx: 0
  property var recentActivity: []

  readonly property string runtimeDir: Quickshell.env("XDG_RUNTIME_DIR") || "/tmp"
  readonly property string statePath: runtimeDir + "/linux-passkey/state.json"

  function close() { popupOpen = false }

  function open() { popupOpen = true }

  // Neutralize any markup-shaped input from IPC/files before passing to
  // tooltips or shared sinks.
  function plainText(value, maxLen) {
    var limit = maxLen || 120
    var s = String(value === undefined || value === null ? "" : value)
    s = s.replace(/[\r\n\t]+/g, " ").replace(/[<>]/g, "")
    return s.length > limit ? s.slice(0, limit) : s
  }

  function applyStateJson(rawText) {
    if (!rawText || rawText.length > 65536) return
    try {
      var data = JSON.parse(rawText)
      if (typeof data.serviceRunning === "boolean") serviceRunning = data.serviceRunning
      if (typeof data.passkeyCount === "number" && data.passkeyCount >= 0 && data.passkeyCount < 10000)
        passkeyCount = Math.floor(data.passkeyCount)
      if (typeof data.requireVerificationAlways === "boolean")
        requireVerificationAlways = data.requireVerificationAlways

      if (data.pendingRequest && typeof data.pendingRequest === "object") {
        pendingKind = data.pendingRequest.kind === "create" ? "create" : "get"
        pendingRpId = plainText(data.pendingRequest.rpId, 128)
        pendingUsername = plainText(data.pendingRequest.username, 128)
        var accts = []
        if (Array.isArray(data.pendingRequest.accounts)) {
          for (var i = 0; i < Math.min(data.pendingRequest.accounts.length, 8); i++) {
            var a = data.pendingRequest.accounts[i]
            if (a && typeof a === "object") {
              accts.push({
                id: plainText(a.id, 64),
                label: plainText(a.username || a.displayName || "Account", 80)
              })
            }
          }
        }
        pendingAccounts = accts
        selectedAccountIdx = 0
        hasPendingRequest = pendingRpId.length > 0
        if (hasPendingRequest) popupOpen = true
      } else {
        hasPendingRequest = false
        pendingRpId = ""
        pendingUsername = ""
        pendingAccounts = []
      }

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
      // Ignore malformed transient writes while passkeyd updates state.json
    }
  }

  function respondToPending(approved) {
    var reqAccount = (pendingAccounts.length > 0 && pendingAccounts[selectedAccountIdx])
      ? pendingAccounts[selectedAccountIdx].id
      : ""
    if (root.bar) {
      var cmd = approved
        ? "linux-passkey-ctl approve " + JSON.stringify(reqAccount)
        : "linux-passkey-ctl deny"
      root.bar.run(cmd)
    }
    hasPendingRequest = false
  }

  function toggleRequireAlways() {
    requireVerificationAlways = !requireVerificationAlways
    if (root.bar) {
      root.bar.run("linux-passkey-ctl set-require-uv " + (requireVerificationAlways ? "1" : "0"))
    }
  }

  function openManager() {
    popupOpen = false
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

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.hasPendingRequest ? "\u{f0498}" : "\u{f0306}"
    active: root.hasPendingRequest
    tooltipText: root.hasPendingRequest
      ? strings.t("tooltip.pending").arg(root.plainText(root.pendingRpId, 80))
      : (root.serviceRunning ? strings.t("tooltip.ready") : strings.t("tooltip.offline"))
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton) {
        root.openManager()
      } else {
        root.popupOpen = !root.popupOpen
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
          text: "\u{f0306}"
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
              : (root.serviceRunning ? strings.t("status.ready") : strings.t("status.offline"))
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

      // Active browser approval drawer (register or sign-in + account picker)
      Column {
        width: parent.width
        spacing: Style.space(8)
        visible: root.hasPendingRequest

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.WordWrap
          text: (root.pendingKind === "create"
            ? strings.t("prompt.create")
            : strings.t("prompt.use")).arg(root.pendingRpId)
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

      // Idle summary & quick controls
      Column {
        width: parent.width
        spacing: Style.space(8)
        visible: !root.hasPendingRequest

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

        Button {
          width: parent.width
          text: strings.t("action.openManager")
          iconText: "\u{f0565}"
          bordered: true
          onClicked: root.openManager()
        }
      }
    }
  }
}
