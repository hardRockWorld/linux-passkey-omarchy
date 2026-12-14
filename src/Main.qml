import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 960
    height: 680
    minimumWidth: 680
    minimumHeight: 480
    visible: true
    title: qsTr("Passkeys")
    color: theme.background

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft
    readonly property bool typing: searchField.activeFocus || createDialog.opened || resetDialog.opened || help.opened
    readonly property bool locked: backend.locked

    // 0 = normal manager view, 1 = pending browser approval banner/focus
    readonly property int mode: backend.hasPendingRequest ? 1 : 0

    function errorMessageFor(key) {
        if (key === "missing_fields") return qsTr("Enter both a website and an account name.")
        if (key === "save_failed") return qsTr("Could not save passkey storage.")
        if (key === "service_unavailable") return qsTr("passkeyd user service is not installed or could not be switched.")
        if (key === "reset_cancelled") return qsTr("Reset cancelled because verification did not complete.")
        if (key === "verification_failed") return qsTr("System login verification was cancelled or failed.")
        if (key === "locked") return qsTr("Unlock Passkeys with your fingerprint first.")
        if (key === "unlock_failed") return qsTr("Fingerprint verification was cancelled or failed. Try again.")
        return ""
    }

    Shortcut { sequence: "?"; enabled: !win.typing && !win.locked; onActivated: help.open() }
    Shortcut { sequence: "F1"; enabled: !win.locked; onActivated: help.opened ? help.close() : help.open() }
    Shortcut { sequence: "Q"; enabled: !win.typing && !win.locked; onActivated: Qt.quit() }
    Shortcut { sequence: "Ctrl+Q"; onActivated: Qt.quit() }
    Shortcut { sequence: "N"; enabled: !win.typing && !win.locked; onActivated: createDialog.open() }
    Shortcut { sequence: "Ctrl+N"; enabled: !win.locked; onActivated: createDialog.open() }
    Shortcut { sequence: "Ctrl+F"; enabled: !win.locked; onActivated: searchField.forceActiveFocus() }
    Shortcut { sequence: "V"; enabled: !win.typing && !win.locked; onActivated: backend.toggleRequireVerification() }
    Shortcut { sequence: "R"; enabled: !win.typing && !win.locked; onActivated: resetDialog.open() }
    Shortcut { sequence: "Ctrl+L"; enabled: !win.locked; onActivated: backend.lock() }
    Shortcut { sequence: "Up"; enabled: !win.typing && !win.locked && passkeyList.count > 0; onActivated: {
        var next = Math.max(0, backend.selectedIndex - 1)
        backend.selectIndex(next)
    } }
    Shortcut { sequence: "Down"; enabled: !win.typing && !win.locked && passkeyList.count > 0; onActivated: {
        var next = Math.min(passkeyList.count - 1, backend.selectedIndex + 1)
        backend.selectIndex(next)
    } }
    Shortcut { sequence: "Delete"; enabled: !win.typing && !win.locked && backend.selectedIndex >= 0; onActivated: backend.deleteSelected() }
    Shortcut { sequence: "Escape"; enabled: !win.locked; onActivated: {
        if (searchField.activeFocus) {
            searchField.focus = false
        } else if (help.opened) {
            help.close()
        }
    } }

    Item {
        anchors.fill: parent
        LayoutMirroring.enabled: win.rightToLeft
        LayoutMirroring.childrenInherit: true

        ColumnLayout {
            anchors.fill: parent
            spacing: 0

            // Top status and search header
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: headerCol.implicitHeight + 24
                color: theme.colors.lighter_background || theme.background

                ColumnLayout {
                    id: headerCol
                    anchors.fill: parent
                    anchors.margins: 12
                    spacing: 10

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 12

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2

                            Label {
                                objectName: "appTitle"
                                text: qsTr("Passkeys")
                                font.pixelSize: 20
                                font.bold: true
                            }
                            Label {
                                Layout.fillWidth: true
                                text: qsTr("%Ln passkeys stored", "", backend.totalCount)
                                color: theme.colors.muted || theme.foreground
                                font.pixelSize: 12
                                elide: Text.ElideRight
                            }
                        }

                        // Service pill
                        Rectangle {
                            Layout.preferredHeight: 30
                            Layout.preferredWidth: svcRow.implicitWidth + 20
                            radius: Math.min(4, theme.radius)
                            color: backend.serviceRunning
                                ? Qt.alpha(theme.colors.green || theme.accent, 0.16)
                                : Qt.alpha(theme.colors.yellow || theme.foreground, 0.14)
                            border.color: backend.serviceRunning
                                ? (theme.colors.green || theme.accent)
                                : (theme.colors.muted || theme.foreground)

                            RowLayout {
                                id: svcRow
                                anchors.centerIn: parent
                                spacing: 6

                                Rectangle {
                                    Layout.preferredWidth: 8
                                    Layout.preferredHeight: 8
                                    radius: 4
                                    color: backend.serviceRunning
                                        ? (theme.colors.green || theme.accent)
                                        : (theme.colors.yellow || theme.foreground)
                                }
                                Label {
                                    text: backend.serviceRunning ? qsTr("passkeyd active") : qsTr("passkeyd stopped")
                                    font.pixelSize: 12
                                }
                            }

                            MouseArea {
                                anchors.fill: parent
                                onClicked: backend.toggleService()
                            }
                        }

                        // Omarchy plugin indicator
                        Rectangle {
                            Layout.preferredHeight: 30
                            Layout.preferredWidth: pluginLabel.implicitWidth + 20
                            radius: Math.min(4, theme.radius)
                            color: Qt.alpha(theme.accent, 0.14)
                            border.color: backend.omarchyPluginInstalled ? theme.accent : (theme.colors.muted || theme.foreground)

                            Label {
                                id: pluginLabel
                                anchors.centerIn: parent
                                text: backend.omarchyPluginInstalled ? qsTr("Omarchy bar plugin ready") : qsTr("Standalone mode")
                                font.pixelSize: 12
                            }
                        }

                        Button {
                            id: newPasskeyBtn
                            objectName: "newPasskeyButton"
                            text: qsTr("New Passkey")
                            highlighted: true
                            Material.roundedScale: theme.radius
                            focusPolicy: Qt.NoFocus
                            onClicked: createDialog.open()
                            contentItem: Label {
                                text: newPasskeyBtn.text
                                font: newPasskeyBtn.font
                                color: theme.accentForeground
                                horizontalAlignment: Text.AlignHCenter
                                verticalAlignment: Text.AlignVCenter
                            }
                        }

                        Button {
                            text: "?"
                            Material.roundedScale: theme.radius
                            focusPolicy: Qt.NoFocus
                            onClicked: help.open()
                        }

                        Button {
                            objectName: "lockButton"
                            text: qsTr("Lock")
                            Material.roundedScale: theme.radius
                            focusPolicy: Qt.NoFocus
                            onClicked: backend.lock()
                        }
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8

                        TextField {
                            id: searchField
                            objectName: "searchField"
                            Layout.fillWidth: true
                            placeholderText: qsTr("Search by website, username, or key type…")
                            Material.roundedScale: theme.radius
                            onTextChanged: backend.setSearchQuery(text)
                        }

                        Button {
                            text: qsTr("All")
                            flat: backend.filterMode !== "all"
                            Material.roundedScale: theme.radius
                            focusPolicy: Qt.NoFocus
                            onClicked: backend.setFilterMode("all")
                        }
                        Button {
                            text: qsTr("Passkeys")
                            flat: backend.filterMode !== "discoverable"
                            Material.roundedScale: theme.radius
                            focusPolicy: Qt.NoFocus
                            onClicked: backend.setFilterMode("discoverable")
                        }
                        Button {
                            text: qsTr("2FA Keys")
                            flat: backend.filterMode !== "security-key"
                            Material.roundedScale: theme.radius
                            focusPolicy: Qt.NoFocus
                            onClicked: backend.setFilterMode("security-key")
                        }
                    }

                    // Non-fatal error notice bar
                    Rectangle {
                        Layout.fillWidth: true
                        visible: backend.lastErrorKey !== ""
                        Layout.preferredHeight: visible ? errRow.implicitHeight + 12 : 0
                        radius: Math.min(4, theme.radius)
                        color: Qt.alpha(theme.colors.red || theme.accent, 0.16)
                        border.color: theme.colors.red || theme.accent

                        RowLayout {
                            id: errRow
                            anchors.fill: parent
                            anchors.margins: 6
                            spacing: 8

                            Label {
                                Layout.fillWidth: true
                                wrapMode: Text.Wrap
                                text: win.errorMessageFor(backend.lastErrorKey)
                            }
                            Button {
                                text: qsTr("Dismiss")
                                flat: true
                                Material.roundedScale: theme.radius
                                focusPolicy: Qt.NoFocus
                                onClicked: backend.clearError()
                            }
                        }
                    }
                }
            }

            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 1
                color: theme.colors.selection
            }

            // Main two-pane workspace
            RowLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: 0

                // Left list pane
                Rectangle {
                    Layout.preferredWidth: 320
                    Layout.fillHeight: true
                    color: theme.colors.lighter_background || theme.background

                    ListView {
                        id: passkeyList
                        objectName: "passkeyList"
                        anchors.fill: parent
                        anchors.margins: 8
                        clip: true
                        model: backend.passkeys
                        currentIndex: backend.selectedIndex
                        spacing: 4
                        delegate: Rectangle {
                            required property int index
                            required property var modelData
                            width: ListView.view.width
                            height: 54
                            radius: Math.min(4, theme.radius)
                            color: index === backend.selectedIndex ? theme.colors.selection : "transparent"

                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 12
                                anchors.rightMargin: 12
                                spacing: 8

                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 2

                                    Label {
                                        Layout.fillWidth: true
                                        text: modelData.rpId || ""
                                        font.bold: true
                                        elide: Text.ElideRight
                                    }
                                    Label {
                                        Layout.fillWidth: true
                                        text: modelData.username || ""
                                        color: theme.colors.muted || theme.foreground
                                        font.pixelSize: 12
                                        elide: Text.ElideRight
                                    }
                                }

                                Label {
                                    text: modelData.alg || "ES256"
                                    font.pixelSize: 11
                                    color: theme.accent
                                }
                            }

                            MouseArea {
                                anchors.fill: parent
                                onClicked: backend.selectIndex(index)
                            }
                        }
                    }

                    Label {
                        objectName: "emptyListLabel"
                        anchors.centerIn: parent
                        width: parent.width - 32
                        horizontalAlignment: Text.AlignHCenter
                        wrapMode: Text.Wrap
                        visible: passkeyList.count === 0
                        text: backend.totalCount === 0
                            ? qsTr("No passkeys yet. Press N to add one or sign in on a website.")
                            : qsTr("No passkeys match your search.")
                        color: theme.colors.muted || theme.foreground
                    }
                }

                Rectangle {
                    Layout.preferredWidth: 1
                    Layout.fillHeight: true
                    color: theme.colors.selection
                }

                // Right detail / pending approval pane
                StackLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    currentIndex: win.mode

                    // Mode 0: Inspector & security preferences
                    Item {
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 24
                            spacing: 18

                            // Selected passkey detail card
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 10
                                visible: backend.selectedIndex >= 0

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 12

                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 2

                                        Label {
                                            objectName: "detailRpId"
                                            Layout.fillWidth: true
                                            text: backend.selectedPasskey.rpId || ""
                                            font.pixelSize: 24
                                            font.bold: true
                                            elide: Text.ElideRight
                                        }
                                        Label {
                                            Layout.fillWidth: true
                                            text: backend.selectedPasskey.username || ""
                                            color: theme.colors.muted || theme.foreground
                                            font.pixelSize: 14
                                            elide: Text.ElideRight
                                        }
                                    }

                                    Button {
                                        objectName: "deleteButton"
                                        text: qsTr("Delete")
                                        Material.roundedScale: theme.radius
                                        focusPolicy: Qt.NoFocus
                                        onClicked: backend.deleteSelected()
                                    }
                                }

                                GridLayout {
                                    Layout.fillWidth: true
                                    columns: 2
                                    columnSpacing: 16
                                    rowSpacing: 8

                                    Label { text: qsTr("Credential ID"); color: theme.colors.muted || theme.foreground }
                                    Label { Layout.fillWidth: true; text: backend.selectedPasskey.id || ""; elide: Text.ElideMiddle }

                                    Label { text: qsTr("Algorithm"); color: theme.colors.muted || theme.foreground }
                                    Label { Layout.fillWidth: true; text: backend.selectedPasskey.alg || "ES256" }

                                    Label { text: qsTr("Credential type"); color: theme.colors.muted || theme.foreground }
                                    Label {
                                        Layout.fillWidth: true
                                        text: backend.selectedPasskey.discoverable
                                            ? qsTr("Discoverable passkey (username-less)")
                                            : qsTr("Non-discoverable security key (2FA)")
                                    }

                                    Label { text: qsTr("Protection"); color: theme.colors.muted || theme.foreground }
                                    Label {
                                        Layout.fillWidth: true
                                        text: qsTr("credProtect level %1 • AES-256-GCM keyring")
                                            .arg(Number(backend.selectedPasskey.credProtect || 2).toLocaleString(Qt.locale(), 'f', 0))
                                    }

                                    Label { text: qsTr("PRF / hmac-secret"); color: theme.colors.muted || theme.foreground }
                                    Label {
                                        Layout.fillWidth: true
                                        text: backend.selectedPasskey.hmacSecret ? qsTr("Enabled") : qsTr("Off")
                                    }
                                }
                            }

                            Label {
                                Layout.fillWidth: true
                                visible: backend.selectedIndex < 0
                                wrapMode: Text.Wrap
                                text: qsTr("Select a passkey on the left to inspect its details, or create a new passkey to test.")
                                color: theme.colors.muted || theme.foreground
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                Layout.preferredHeight: 1
                                color: theme.colors.selection
                            }

                            // Global authenticator controls
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 10

                                Label {
                                    text: qsTr("Authenticator settings")
                                    font.pixelSize: 16
                                    font.bold: true
                                }

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 12

                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 2

                                        Label { text: qsTr("Require verification every time") }
                                        Label {
                                            Layout.fillWidth: true
                                            wrapMode: Text.Wrap
                                            text: qsTr("Ask for your Omarchy password or fingerprint via polkit on every sign-in.")
                                            color: theme.colors.muted || theme.foreground
                                            font.pixelSize: 12
                                        }
                                    }

                                    Switch {
                                        objectName: "requireUvSwitch"
                                        checked: backend.requireVerificationAlways
                                        focusPolicy: Qt.NoFocus
                                        onToggled: backend.toggleRequireVerification()
                                    }
                                }

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 12

                                    Label {
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        text: qsTr("Omarchy bar integration runs in the top bar widget and delegates login prompts to omarchy.polkit.")
                                        color: theme.colors.muted || theme.foreground
                                        font.pixelSize: 12
                                    }

                                    Button {
                                        objectName: "resetButton"
                                        text: qsTr("Reset Everything")
                                        Material.roundedScale: theme.radius
                                        focusPolicy: Qt.NoFocus
                                        onClicked: resetDialog.open()
                                    }
                                }
                            }

                            Item { Layout.fillHeight: true }
                        }
                    }

                    // Mode 1: Pending browser approval card
                    Item {
                        ColumnLayout {
                            anchors.centerIn: parent
                            width: Math.min(460, parent.width - 48)
                            spacing: 16

                            Label {
                                Layout.fillWidth: true
                                horizontalAlignment: Text.AlignHCenter
                                text: backend.pendingKind === "create"
                                    ? qsTr("Create a passkey for %1").arg(backend.pendingRpId)
                                    : qsTr("Sign in to %1").arg(backend.pendingRpId)
                                font.pixelSize: 22
                                font.bold: true
                                wrapMode: Text.Wrap
                            }

                            Label {
                                Layout.fillWidth: true
                                horizontalAlignment: Text.AlignHCenter
                                visible: backend.pendingUsername !== ""
                                text: qsTr("Account: %1").arg(backend.pendingUsername)
                                color: theme.colors.muted || theme.foreground
                            }

                            Label {
                                Layout.fillWidth: true
                                horizontalAlignment: Text.AlignHCenter
                                wrapMode: Text.Wrap
                                text: qsTr("Approving opens your Omarchy polkit prompt for password or fingerprint confirmation.")
                                color: theme.colors.muted || theme.foreground
                            }

                            RowLayout {
                                Layout.alignment: Qt.AlignHCenter
                                spacing: 12

                                Button {
                                    id: approveBtn
                                    text: qsTr("Verify & Approve")
                                    highlighted: true
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: backend.approvePending()
                                    contentItem: Label {
                                        text: approveBtn.text
                                        font: approveBtn.font
                                        color: theme.accentForeground
                                        horizontalAlignment: Text.AlignHCenter
                                        verticalAlignment: Text.AlignVCenter
                                    }
                                }

                                Button {
                                    text: qsTr("Cancel")
                                    Material.roundedScale: theme.radius
                                    focusPolicy: Qt.NoFocus
                                    onClicked: backend.denyPending()
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Lock screen: covers everything until a fingerprint unlock mints a
    // session token. The daemon enforces the same rule, so hiding this would
    // still not expose the vault.
    Rectangle {
        id: lockScreen
        objectName: "lockScreen"
        anchors.fill: parent
        visible: win.locked
        z: 1000
        color: theme.background
        focus: visible

        ColumnLayout {
            anchors.centerIn: parent
            width: Math.min(420, parent.width - 64)
            spacing: 14

            Image {
                source: "qrc:/passkeys.svg"
                sourceSize.width: 72
                sourceSize.height: 72
                Layout.preferredWidth: 72
                Layout.preferredHeight: 72
                Layout.alignment: Qt.AlignHCenter
                opacity: 0.92
            }

            Label {
                objectName: "lockTitle"
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                text: qsTr("Passkeys is locked")
                font.pixelSize: 26
                font.bold: true
            }

            Label {
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                text: qsTr("Unlock with your fingerprint to view or manage stored passkeys.")
                color: theme.colors.muted || theme.foreground
            }

            Label {
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                visible: backend.hasPendingRequest
                text: qsTr("A website is waiting for a passkey approval.")
                color: theme.accent
                font.bold: true
            }

            Button {
                id: unlockButton
                objectName: "unlockButton"
                Layout.fillWidth: true
                Layout.topMargin: 6
                text: backend.unlockBusy
                    ? qsTr("Waiting for fingerprint…")
                    : qsTr("Unlock with fingerprint")
                enabled: backend.serviceRunning && !backend.unlockBusy
                highlighted: true
                Material.roundedScale: theme.radius
                focusPolicy: Qt.StrongFocus
                onClicked: backend.unlock()
                contentItem: Label {
                    text: unlockButton.text
                    font: unlockButton.font
                    color: theme.accentForeground
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }

            Label {
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                visible: !backend.serviceRunning
                text: qsTr("passkeyd is not running, so the vault cannot be unlocked.")
                color: theme.colors.red || theme.accent
            }

            Label {
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                visible: backend.lastErrorKey !== "" && backend.serviceRunning
                text: win.errorMessageFor(backend.lastErrorKey)
                color: theme.colors.red || theme.accent
                font.pixelSize: 12
            }

            Label {
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                text: qsTr("Locks automatically after %1 seconds. Browser sign-in prompts still ask for your fingerprint while this window is locked.")
                    .arg(backend.unlockTimeoutSeconds)
                color: theme.colors.muted || theme.foreground
                font.pixelSize: 11
            }
        }
    }

    // Create Passkey dialog
    Dialog {
        id: createDialog
        objectName: "createDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        title: qsTr("New Passkey")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }
        standardButtons: Dialog.Ok | Dialog.Cancel
        onOpened: {
            rpField.text = ""
            userField.text = ""
            discoverableCheck.checked = true
            rpField.forceActiveFocus()
        }
        onClosed: {
            rpField.focus = false
            userField.focus = false
            win.contentItem.forceActiveFocus()
        }
        onAccepted: backend.createPasskey(
            rpField.text,
            userField.text,
            algCombo.currentIndex === 1 ? "EdDSA" : "ES256",
            discoverableCheck.checked
        )

        ColumnLayout {
            implicitWidth: 360
            spacing: 12
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            TextField {
                id: rpField
                objectName: "rpField"
                Layout.fillWidth: true
                placeholderText: qsTr("Website (e.g. account.example.com)")
                Material.roundedScale: theme.radius
                onAccepted: userField.forceActiveFocus()
            }

            TextField {
                id: userField
                objectName: "userField"
                Layout.fillWidth: true
                placeholderText: qsTr("Username or email")
                Material.roundedScale: theme.radius
                onAccepted: createDialog.accept()
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 12

                Label { text: qsTr("Key algorithm") }

                ComboBox {
                    id: algCombo
                    Layout.fillWidth: true
                    Material.roundedScale: theme.radius
                    model: ["ES256", "EdDSA"]
                }
            }

            CheckBox {
                id: discoverableCheck
                checked: true
                text: qsTr("Discoverable passkey (username-less sign-in)")
            }
        }
    }

    // Reset Everything confirmation dialog
    Dialog {
        id: resetDialog
        objectName: "resetDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        title: qsTr("Reset Everything")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }
        standardButtons: Dialog.Yes | Dialog.Cancel
        onAccepted: backend.resetEverything()

        ColumnLayout {
            implicitWidth: 340
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: qsTr("Delete all stored passkeys and reset authenticator settings? This cannot be undone.")
            }
        }
    }

    // Keyboard shortcuts overlay
    Popup {
        id: help
        objectName: "help"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        padding: 24
        background: Rectangle {
            color: theme.background
            border.color: theme.colors.selection
            radius: theme.radius
        }

        ColumnLayout {
            spacing: 8
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Repeater {
                model: [
                    { keys: "N", action: qsTr("Create a new passkey") },
                    { keys: "Up / Down", action: qsTr("Select passkey") },
                    { keys: "Delete", action: qsTr("Delete selected passkey") },
                    { keys: "Ctrl+F", action: qsTr("Search passkeys") },
                    { keys: "V", action: qsTr("Toggle verification every time") },
                    { keys: "R", action: qsTr("Reset everything") },
                    { keys: "Ctrl+L", action: qsTr("Lock the app") },
                    { keys: "? / F1", action: qsTr("Show or hide the shortcuts") },
                    { keys: "Q", action: qsTr("Quit") }
                ]
                delegate: RowLayout {
                    required property var modelData
                    spacing: 24

                    Label {
                        Layout.preferredWidth: 88
                        text: modelData.keys
                        color: theme.accent
                        font.bold: true
                    }
                    Label { text: modelData.action }
                }
            }
        }
    }
}
