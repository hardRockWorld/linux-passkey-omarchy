#include "backend.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QProcess>
#include <QRandomGenerator>
#include <QSaveFile>
#include <QStandardPaths>

namespace {

QString defaultRuntimeDir() {
    const QString base = qEnvironmentVariable("XDG_RUNTIME_DIR");
    return (base.isEmpty() ? QStringLiteral("/tmp") : base) + QStringLiteral("/linux-passkey");
}

QString defaultDataDir() {
    const QString base = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    return (base.isEmpty() ? QDir::homePath() + QStringLiteral("/.local/share") : base)
           + QStringLiteral("/linux-passkey");
}

QString defaultOmarchyPluginDir() {
    return QDir::homePath() + QStringLiteral("/.config/omarchy/plugins/local.passkey");
}

QString generateCredentialId() {
    QByteArray raw(12, Qt::Uninitialized);
    for (int i = 0; i < raw.size(); ++i)
        raw[i] = static_cast<char>(QRandomGenerator::global()->bounded(256));
    return QStringLiteral("cred_") + QString::fromLatin1(raw.toHex());
}

} // namespace

Backend::Backend(QObject *parent)
    : Backend(defaultRuntimeDir(), defaultDataDir(), defaultOmarchyPluginDir(), parent) {}

Backend::Backend(const QString &runtimeDir, const QString &dataDir, const QString &omarchyPluginDir, QObject *parent)
    : QObject(parent)
    , m_runtimeDir(runtimeDir)
    , m_dataDir(dataDir)
    , m_omarchyPluginDir(omarchyPluginDir)
    , m_locked(qEnvironmentVariableIntValue("LINUX_PASSKEY_DISABLE_APP_LOCK") == 0) {
    m_lockTimer.setSingleShot(true);
    connect(&m_lockTimer, &QTimer::timeout, this, &Backend::lock);

    loadLocalVault();
    initWatchers();
    refreshFromDaemonState();
    rebuildFiltered();
}

void Backend::initWatchers() {
    connect(&m_watcher, &QFileSystemWatcher::fileChanged, this, &Backend::onWatchedPathChanged);
    connect(&m_watcher, &QFileSystemWatcher::directoryChanged, this, &Backend::onWatchedPathChanged);

    auto watchNearest = [this](const QString &targetPath) {
        QFileInfo info(targetPath);
        if (info.exists()) {
            m_watcher.addPath(targetPath);
            return;
        }
        QDir parent = info.dir();
        while (!parent.exists() && !parent.isRoot())
            parent = QFileInfo(parent.absolutePath()).dir();
        if (parent.exists())
            m_watcher.addPath(parent.absolutePath());
    };

    watchNearest(m_runtimeDir + QStringLiteral("/state.json"));
    watchNearest(m_omarchyPluginDir + QStringLiteral("/manifest.json"));
}

void Backend::onWatchedPathChanged(const QString &path) {
    // Atomic replacements swap the inode, so re-arm the watcher on the target path.
    if (QFileInfo::exists(path) && !m_watcher.files().contains(path) && !m_watcher.directories().contains(path))
        m_watcher.addPath(path);
    const QString stateFile = m_runtimeDir + QStringLiteral("/state.json");
    if (QFileInfo::exists(stateFile) && !m_watcher.files().contains(stateFile))
        m_watcher.addPath(stateFile);
    const QString pluginFile = m_omarchyPluginDir + QStringLiteral("/manifest.json");
    if (QFileInfo::exists(pluginFile) && !m_watcher.files().contains(pluginFile))
        m_watcher.addPath(pluginFile);

    refreshFromDaemonState();
}

void Backend::loadLocalVault() {
    if (m_locked)
        return;
    QFile file(m_dataDir + QStringLiteral("/credentials.json"));
    if (!file.open(QIODevice::ReadOnly))
        return;

    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll());
    if (!doc.isObject())
        return;

    const QJsonObject root = doc.object();
    m_requireVerificationAlways = root.value(QStringLiteral("requireVerificationAlways")).toBool(true);
    m_all.clear();
    const QJsonArray creds = root.value(QStringLiteral("credentials")).toArray();
    for (const QJsonValue &val : creds) {
        if (val.isObject())
            m_all.append(val.toObject().toVariantMap());
    }
}

bool Backend::saveLocalVault() {
    if (!QDir().mkpath(m_dataDir)) {
        setErrorKey(QStringLiteral("save_failed"));
        return false;
    }

    QJsonArray creds;
    for (const QVariant &item : std::as_const(m_all))
        creds.append(QJsonObject::fromVariantMap(item.toMap()));

    QJsonObject root;
    root.insert(QStringLiteral("requireVerificationAlways"), m_requireVerificationAlways);
    root.insert(QStringLiteral("credentials"), creds);

    QSaveFile out(m_dataDir + QStringLiteral("/credentials.json"));
    out.setDirectWriteFallback(false);
    if (!out.open(QIODevice::WriteOnly)) {
        setErrorKey(QStringLiteral("save_failed"));
        return false;
    }
    const QByteArray payload = QJsonDocument(root).toJson(QJsonDocument::Indented);
    if (out.write(payload) != payload.size() || !out.commit()) {
        setErrorKey(QStringLiteral("save_failed"));
        return false;
    }
    return true;
}

void Backend::refreshFromDaemonState() {
    const bool pluginNow = QFileInfo::exists(m_omarchyPluginDir + QStringLiteral("/manifest.json"));
    bool daemonRunning = false;
    bool nextRequireUv = m_requireVerificationAlways;
    bool nextPending = false;
    QString nextKind;
    QString nextRpId;
    QString nextUser;

    QFile stateFile(m_runtimeDir + QStringLiteral("/state.json"));
    if (stateFile.open(QIODevice::ReadOnly)) {
        const QJsonObject obj = QJsonDocument::fromJson(stateFile.readAll()).object();
        daemonRunning = obj.value(QStringLiteral("serviceRunning")).toBool(false)
                        && QFileInfo::exists(m_runtimeDir + QStringLiteral("/passkeyd.sock"));
        if (obj.contains(QStringLiteral("requireVerificationAlways")))
            nextRequireUv = obj.value(QStringLiteral("requireVerificationAlways")).toBool(true);
        const QJsonValue pendingVal = obj.value(QStringLiteral("pendingRequest"));
        if (!m_locked && pendingVal.isObject()) {
            // The daemon only publishes site/account details in state.json
            // shape when it has a detail worth showing; while locked it
            // publishes a redacted {kind, locked} object with no rpId, which
            // the locked branch below ignores in favour of hasPendingRequest.
            const QJsonObject p = pendingVal.toObject();
            nextRpId = p.value(QStringLiteral("rpId")).toString();
            if (!nextRpId.isEmpty()) {
                nextPending = true;
                nextKind = p.value(QStringLiteral("kind")).toString(QStringLiteral("get"));
                nextUser = p.value(QStringLiteral("username")).toString();
            }
        } else if (obj.contains(QStringLiteral("hasPendingRequest"))) {
            nextPending = obj.value(QStringLiteral("hasPendingRequest")).toBool(false);
        }
    }

    // While unlocked, ask the daemon for this session's view: it includes the
    // pending site name and username that the shared state file deliberately
    // hides while no token is present.
    if (daemonRunning && !m_locked) {
        QVariantMap status;
        if (sendDaemonCommand({{QStringLiteral("op"), QStringLiteral("status")},
                               {QStringLiteral("token"), m_token}},
                              &status)
            && status.value(QStringLiteral("ok")).toBool()) {
            nextRequireUv = status.value(QStringLiteral("requireVerificationAlways"), true).toBool();
            const QVariant pendingVal = status.value(QStringLiteral("pendingRequest"));
            if (pendingVal.canConvert<QVariantMap>()) {
                const QVariantMap p = pendingVal.toMap();
                nextRpId = p.value(QStringLiteral("rpId")).toString();
                if (!nextRpId.isEmpty()) {
                    nextPending = true;
                    nextKind = p.value(QStringLiteral("kind"), QStringLiteral("get")).toString();
                    nextUser = p.value(QStringLiteral("username")).toString();
                }
            }
        } else if (status.value(QStringLiteral("error")).toString() == QStringLiteral("Locked")) {
            lock();
            return;
        }
    } else if (daemonRunning) {
        // Locked: only the fact that something is waiting, never its details.
        QVariantMap status;
        if (sendDaemonCommand({{QStringLiteral("op"), QStringLiteral("status")}}, &status))
            nextPending = status.value(QStringLiteral("hasPendingRequest"), false).toBool();
    }

    if (daemonRunning && !m_locked)
        fetchCredentials();
    else if (m_locked && !m_all.isEmpty()) {
        m_all.clear();
        m_selectedId.clear();
        rebuildFiltered();
    }

    if (daemonRunning != m_serviceRunning || pluginNow != m_omarchyPluginInstalled) {
        m_serviceRunning = daemonRunning;
        m_omarchyPluginInstalled = pluginNow;
        emit serviceChanged();
    }
    if (nextRequireUv != m_requireVerificationAlways) {
        m_requireVerificationAlways = nextRequireUv;
        emit settingsChanged();
    }
    if (nextPending != m_hasPendingRequest || nextKind != m_pendingKind
        || nextRpId != m_pendingRpId || nextUser != m_pendingUsername) {
        m_hasPendingRequest = nextPending;
        m_pendingKind = nextKind;
        m_pendingRpId = nextRpId;
        m_pendingUsername = nextUser;
        emit pendingChanged();
    }
}

void Backend::fetchCredentials() {
    if (m_locked || m_token.isEmpty())
        return;
    QVariantMap listResp;
    if (!sendDaemonCommand({{QStringLiteral("op"), QStringLiteral("list")},
                            {QStringLiteral("token"), m_token}},
                           &listResp))
        return;
    if (!listResp.value(QStringLiteral("ok")).toBool()) {
        if (listResp.value(QStringLiteral("error")).toString() == QStringLiteral("Locked"))
            lock();
        return;
    }
    m_all = listResp.value(QStringLiteral("credentials")).toList();
    rebuildFiltered();
}

bool Backend::sendDaemonCommand(const QVariantMap &request, QVariantMap *response, int timeoutMs) const {
    const QString sockPath = m_runtimeDir + QStringLiteral("/passkeyd.sock");
    if (!QFileInfo::exists(sockPath))
        return false;

    QLocalSocket sock;
    sock.connectToServer(sockPath);
    if (!sock.waitForConnected(250))
        return false;

    // Attach this surface's unlock token to every request that does not carry
    // one explicitly (lock() passes the token it is revoking), so management
    // operations are never sent un-authenticated by accident.
    QVariantMap outgoing = request;
    if (!m_token.isEmpty() && !outgoing.contains(QStringLiteral("token")))
        outgoing.insert(QStringLiteral("token"), m_token);

    QByteArray bytes = QJsonDocument(QJsonObject::fromVariantMap(outgoing)).toJson(QJsonDocument::Compact);
    bytes.append('\n');
    if (sock.write(bytes) != bytes.size() || !sock.waitForBytesWritten(1000))
        return false;

    // passkeyd answers with one newline-terminated JSON object. Some commands
    // (reset, approve) can wait on a fingerprint/polkit prompt, so allow time.
    constexpr int maxResponseBytes = 4 * 1024 * 1024;
    QByteArray data;
    while (!data.contains('\n') && data.size() < maxResponseBytes) {
        if (!sock.waitForReadyRead(timeoutMs))
            break;
        data.append(sock.readAll());
        if (sock.state() != QLocalSocket::ConnectedState && data.isEmpty())
            break;
    }

    const int newline = data.indexOf('\n');
    if (newline >= 0)
        data.truncate(newline);

    const QJsonDocument doc = QJsonDocument::fromJson(data);
    if (!doc.isObject())
        return false;
    if (response)
        *response = doc.object().toVariantMap();
    return true;
}

void Backend::rebuildFiltered() {
    m_filtered.clear();
    const QString needle = m_searchQuery.trimmed().toLower();

    for (const QVariant &item : std::as_const(m_all)) {
        const QVariantMap map = item.toMap();
        const bool disc = map.value(QStringLiteral("discoverable"), true).toBool();
        const bool prf = map.value(QStringLiteral("hmacSecret"), false).toBool();

        if (m_filterMode == QStringLiteral("discoverable") && !disc)
            continue;
        if (m_filterMode == QStringLiteral("security-key") && disc)
            continue;
        if (m_filterMode == QStringLiteral("prf") && !prf)
            continue;

        if (!needle.isEmpty()) {
            const QString hay = (map.value(QStringLiteral("rpId")).toString() + QLatin1Char(' ')
                                 + map.value(QStringLiteral("rpName")).toString() + QLatin1Char(' ')
                                 + map.value(QStringLiteral("username")).toString() + QLatin1Char(' ')
                                 + map.value(QStringLiteral("alg")).toString())
                                    .toLower();
            if (!hay.contains(needle))
                continue;
        }
        m_filtered.append(map);
    }

    int nextIdx = -1;
    if (!m_selectedId.isEmpty()) {
        for (int i = 0; i < m_filtered.size(); ++i) {
            if (m_filtered.at(i).toMap().value(QStringLiteral("id")).toString() == m_selectedId) {
                nextIdx = i;
                break;
            }
        }
    }
    if (nextIdx < 0 && !m_filtered.isEmpty()) {
        nextIdx = 0;
        m_selectedId = m_filtered.at(0).toMap().value(QStringLiteral("id")).toString();
    } else if (m_filtered.isEmpty()) {
        m_selectedId.clear();
    }

    m_selectedIndex = nextIdx;
    emit passkeysChanged();
    emit selectedChanged();
}

QVariantMap Backend::selectedPasskey() const {
    if (m_selectedIndex >= 0 && m_selectedIndex < m_filtered.size())
        return m_filtered.at(m_selectedIndex).toMap();
    return {};
}

void Backend::setSearchQuery(const QString &query) {
    if (m_searchQuery == query)
        return;
    m_searchQuery = query;
    emit filterChanged();
    rebuildFiltered();
}

void Backend::setFilterMode(const QString &mode) {
    if (m_filterMode == mode)
        return;
    m_filterMode = mode;
    emit filterChanged();
    rebuildFiltered();
}

void Backend::selectIndex(int index) {
    if (index < 0 || index >= m_filtered.size())
        return;
    m_selectedIndex = index;
    m_selectedId = m_filtered.at(index).toMap().value(QStringLiteral("id")).toString();
    emit selectedChanged();
}

bool Backend::createPasskey(const QString &rpId, const QString &username, const QString &alg, bool discoverable) {
    if (m_locked) {
        setErrorKey(QStringLiteral("locked"));
        return false;
    }
    const QString cleanRp = rpId.trimmed();
    const QString cleanUser = username.trimmed();
    if (cleanRp.isEmpty() || cleanUser.isEmpty()) {
        setErrorKey(QStringLiteral("missing_fields"));
        return false;
    }

    const QString cleanAlg = (alg == QStringLiteral("EdDSA")) ? QStringLiteral("EdDSA") : QStringLiteral("ES256");

    if (m_serviceRunning) {
        QVariantMap response;
        const bool ok = sendDaemonCommand(
            {
                {QStringLiteral("op"), QStringLiteral("create_local_record")},
                {QStringLiteral("rpId"), cleanRp},
                {QStringLiteral("username"), cleanUser},
                {QStringLiteral("alg"), cleanAlg},
                {QStringLiteral("discoverable"), discoverable},
            },
            &response);
        if (!ok || !response.value(QStringLiteral("ok")).toBool()) {
            setErrorKey(QStringLiteral("save_failed"));
            return false;
        }
        m_selectedId = response.value(QStringLiteral("id")).toString();
        clearError();
        refreshFromDaemonState();
        rebuildFiltered();
        return true;
    }

    const QString now = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);

    QVariantMap record;
    record.insert(QStringLiteral("id"), generateCredentialId());
    record.insert(QStringLiteral("rpId"), cleanRp);
    record.insert(QStringLiteral("rpName"), cleanRp);
    record.insert(QStringLiteral("username"), cleanUser);
    record.insert(QStringLiteral("displayName"), cleanUser);
    record.insert(QStringLiteral("alg"), cleanAlg);
    record.insert(QStringLiteral("discoverable"), discoverable);
    record.insert(QStringLiteral("credProtect"), 2);
    record.insert(QStringLiteral("hmacSecret"), true);
    record.insert(QStringLiteral("createdAt"), now);
    record.insert(QStringLiteral("lastUsedAt"), now);
    record.insert(QStringLiteral("source"), QStringLiteral("app"));
    record.insert(QStringLiteral("browserUsable"), false);

    m_all.prepend(record);
    if (!saveLocalVault())
        return false;

    m_selectedId = record.value(QStringLiteral("id")).toString();
    clearError();
    rebuildFiltered();
    return true;
}

bool Backend::deleteSelected() {
    if (m_locked) {
        setErrorKey(QStringLiteral("locked"));
        return false;
    }
    const QVariantMap current = selectedPasskey();
    if (current.isEmpty())
        return false;

    const QString id = current.value(QStringLiteral("id")).toString();
    if (m_serviceRunning) {
        QVariantMap resp;
        sendDaemonCommand({{QStringLiteral("op"), QStringLiteral("delete")}, {QStringLiteral("id"), id}}, &resp);
    }

    for (int i = 0; i < m_all.size(); ++i) {
        if (m_all.at(i).toMap().value(QStringLiteral("id")).toString() == id) {
            m_all.removeAt(i);
            break;
        }
    }

    if (!m_serviceRunning && !saveLocalVault())
        return false;

    m_selectedId.clear();
    rebuildFiltered();
    return true;
}

void Backend::toggleRequireVerification() {
    if (m_locked) {
        setErrorKey(QStringLiteral("locked"));
        return;
    }
    m_requireVerificationAlways = !m_requireVerificationAlways;
    if (m_serviceRunning) {
        sendDaemonCommand({{QStringLiteral("op"), QStringLiteral("set_require_uv")},
                           {QStringLiteral("value"), m_requireVerificationAlways}});
    } else {
        saveLocalVault();
    }
    emit settingsChanged();
}

void Backend::toggleService() {
    if (m_locked) {
        setErrorKey(QStringLiteral("locked"));
        return;
    }
    const QString action = m_serviceRunning ? QStringLiteral("stop") : QStringLiteral("start");
    auto *proc = new QProcess(this);
    connect(proc, &QProcess::finished, this, [this, proc](int exitCode, QProcess::ExitStatus status) {
        proc->deleteLater();
        if (status != QProcess::NormalExit || exitCode != 0)
            setErrorKey(QStringLiteral("service_unavailable"));
        refreshFromDaemonState();
    });
    proc->start(QStringLiteral("systemctl"), {QStringLiteral("--user"), action, QStringLiteral("passkeyd.service")});
}

void Backend::resetEverything() {
    if (m_locked) {
        setErrorKey(QStringLiteral("locked"));
        return;
    }
    if (m_serviceRunning) {
        QVariantMap resp;
        if (!sendDaemonCommand({{QStringLiteral("op"), QStringLiteral("reset")}}, &resp)
            || !resp.value(QStringLiteral("ok")).toBool()) {
            setErrorKey(QStringLiteral("reset_cancelled"));
            return;
        }
    }
    m_all.clear();
    m_selectedId.clear();
    if (!m_serviceRunning)
        saveLocalVault();
    rebuildFiltered();
}

void Backend::approvePending() {
    if (m_locked) {
        setErrorKey(QStringLiteral("locked"));
        return;
    }
    if (!m_hasPendingRequest)
        return;
    QVariantMap resp;
    if (!sendDaemonCommand({{QStringLiteral("op"), QStringLiteral("approve_pending")},
                            {QStringLiteral("accountId"), QString()}}, &resp)
        || !resp.value(QStringLiteral("ok")).toBool()) {
        setErrorKey(QStringLiteral("verification_failed"));
    }
    refreshFromDaemonState();
}

void Backend::denyPending() {
    if (!m_hasPendingRequest)
        return;
    sendDaemonCommand({{QStringLiteral("op"), QStringLiteral("deny_pending")}});
    refreshFromDaemonState();
}

QString Backend::ctlExecutable() const {
    const QString override = qEnvironmentVariable("LINUX_PASSKEY_CTL");
    if (!override.isEmpty() && QFileInfo(override).isExecutable())
        return override;
    const QString found = QStandardPaths::findExecutable(QStringLiteral("linux-passkey-ctl"));
    if (!found.isEmpty())
        return found;
    const QString local = QDir::homePath() + QStringLiteral("/.local/bin/linux-passkey-ctl");
    return QFileInfo(local).isExecutable() ? local : QString();
}

void Backend::unlock() {
    if (!m_locked || m_unlockBusy)
        return;
    if (!m_serviceRunning) {
        setErrorKey(QStringLiteral("service_unavailable"));
        return;
    }
    const QString ctl = ctlExecutable();
    if (ctl.isEmpty()) {
        setErrorKey(QStringLiteral("unlock_failed"));
        return;
    }

    m_unlockBusy = true;
    emit lockChanged();

    auto *proc = new QProcess(this);
    proc->setProgram(ctl);
    proc->setArguments({QStringLiteral("unlock")});
    connect(proc, &QProcess::errorOccurred, this, [this, proc](QProcess::ProcessError error) {
        if (error != QProcess::FailedToStart)
            return;
        m_unlockBusy = false;
        proc->deleteLater();
        setErrorKey(QStringLiteral("unlock_failed"));
        emit lockChanged();
    });
    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this,
            [this, proc](int exitCode, QProcess::ExitStatus status) {
                const QByteArray out = proc->readAllStandardOutput();
                proc->deleteLater();
                if (!m_unlockBusy)
                    return;
                m_unlockBusy = false;

                const QJsonObject obj = QJsonDocument::fromJson(out).object();
                const QString token = obj.value(QStringLiteral("token")).toString();
                if (status == QProcess::NormalExit && exitCode == 0
                    && obj.value(QStringLiteral("ok")).toBool() && !token.isEmpty()) {
                    m_token = token;
                    m_locked = false;
                    m_unlockTimeoutSeconds =
                        qBound(15, obj.value(QStringLiteral("expiresIn")).toInt(120), 900);
                    m_lockTimer.start(m_unlockTimeoutSeconds * 1000);
                    clearError();
                    emit lockChanged();
                    refreshFromDaemonState();
                } else {
                    m_locked = true;
                    setErrorKey(QStringLiteral("unlock_failed"));
                    emit lockChanged();
                }
            });
    proc->start();
}

void Backend::lock() {
    if (m_locked && m_all.isEmpty())
        return;
    m_lockTimer.stop();
    const QString token = m_token;
    m_token.clear();
    m_locked = true;

    // Revoke this surface's token right away instead of waiting for its TTL.
    if (!token.isEmpty()) {
        QVariantMap ignored;
        sendDaemonCommand({{QStringLiteral("op"), QStringLiteral("lock")},
                           {QStringLiteral("token"), token}},
                          &ignored, 2000);
    }

    m_all.clear();
    m_selectedId.clear();
    m_selectedIndex = -1;
    m_hasPendingRequest = false;
    m_pendingKind.clear();
    m_pendingRpId.clear();
    m_pendingUsername.clear();
    emit pendingChanged();
    rebuildFiltered();
    emit lockChanged();
}

void Backend::clearError() {
    if (m_lastErrorKey.isEmpty())
        return;
    m_lastErrorKey.clear();
    emit errorChanged();
}

void Backend::setErrorKey(const QString &key) {
    m_lastErrorKey = key;
    emit errorChanged();
}
