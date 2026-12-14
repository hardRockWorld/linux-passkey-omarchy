#pragma once

#include <QFileSystemWatcher>
#include <QObject>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>

class Backend : public QObject {
    Q_OBJECT
    Q_PROPERTY(QVariantList passkeys READ passkeys NOTIFY passkeysChanged)
    Q_PROPERTY(int totalCount READ totalCount NOTIFY passkeysChanged)
    Q_PROPERTY(int selectedIndex READ selectedIndex NOTIFY selectedChanged)
    Q_PROPERTY(QVariantMap selectedPasskey READ selectedPasskey NOTIFY selectedChanged)
    Q_PROPERTY(QString searchQuery READ searchQuery NOTIFY filterChanged)
    Q_PROPERTY(QString filterMode READ filterMode NOTIFY filterChanged)
    Q_PROPERTY(bool serviceRunning READ serviceRunning NOTIFY serviceChanged)
    Q_PROPERTY(bool requireVerificationAlways READ requireVerificationAlways NOTIFY settingsChanged)
    Q_PROPERTY(bool locked READ locked NOTIFY lockChanged)
    Q_PROPERTY(bool unlockBusy READ unlockBusy NOTIFY lockChanged)
    Q_PROPERTY(int unlockTimeoutSeconds READ unlockTimeoutSeconds NOTIFY lockChanged)
    Q_PROPERTY(bool omarchyPluginInstalled READ omarchyPluginInstalled NOTIFY serviceChanged)
    Q_PROPERTY(bool hasPendingRequest READ hasPendingRequest NOTIFY pendingChanged)
    Q_PROPERTY(QString pendingKind READ pendingKind NOTIFY pendingChanged)
    Q_PROPERTY(QString pendingRpId READ pendingRpId NOTIFY pendingChanged)
    Q_PROPERTY(QString pendingUsername READ pendingUsername NOTIFY pendingChanged)
    Q_PROPERTY(QString lastErrorKey READ lastErrorKey NOTIFY errorChanged)

public:
    explicit Backend(QObject *parent = nullptr);
    Backend(const QString &runtimeDir, const QString &dataDir, const QString &omarchyPluginDir, QObject *parent = nullptr);

    QVariantList passkeys() const { return m_filtered; }
    int totalCount() const { return m_all.size(); }
    int selectedIndex() const { return m_selectedIndex; }
    QVariantMap selectedPasskey() const;
    QString searchQuery() const { return m_searchQuery; }
    QString filterMode() const { return m_filterMode; }
    bool serviceRunning() const { return m_serviceRunning; }
    bool requireVerificationAlways() const { return m_requireVerificationAlways; }
    bool locked() const { return m_locked; }
    bool unlockBusy() const { return m_unlockBusy; }
    int unlockTimeoutSeconds() const { return m_unlockTimeoutSeconds; }
    bool omarchyPluginInstalled() const { return m_omarchyPluginInstalled; }
    bool hasPendingRequest() const { return m_hasPendingRequest; }
    QString pendingKind() const { return m_pendingKind; }
    QString pendingRpId() const { return m_pendingRpId; }
    QString pendingUsername() const { return m_pendingUsername; }
    QString lastErrorKey() const { return m_lastErrorKey; }

    Q_INVOKABLE void setSearchQuery(const QString &query);
    Q_INVOKABLE void setFilterMode(const QString &mode);
    Q_INVOKABLE void selectIndex(int index);
    Q_INVOKABLE bool createPasskey(const QString &rpId, const QString &username, const QString &alg, bool discoverable);
    Q_INVOKABLE bool deleteSelected();
    Q_INVOKABLE void toggleRequireVerification();
    Q_INVOKABLE void toggleService();
    Q_INVOKABLE void resetEverything();
    Q_INVOKABLE void approvePending();
    Q_INVOKABLE void denyPending();
    Q_INVOKABLE void unlock();
    Q_INVOKABLE void lock();
    Q_INVOKABLE void clearError();

signals:
    void passkeysChanged();
    void selectedChanged();
    void filterChanged();
    void serviceChanged();
    void settingsChanged();
    void lockChanged();
    void pendingChanged();
    void errorChanged();

private slots:
    void onWatchedPathChanged(const QString &path);

private:
    void initWatchers();
    void loadLocalVault();
    bool saveLocalVault();
    void refreshFromDaemonState();
    void fetchCredentials();
    void rebuildFiltered();
    bool sendDaemonCommand(const QVariantMap &request, QVariantMap *response = nullptr, int timeoutMs = 120000) const;
    void setErrorKey(const QString &key);
    QString ctlExecutable() const;

    QString m_runtimeDir;
    QString m_dataDir;
    QString m_omarchyPluginDir;
    QFileSystemWatcher m_watcher;
    QTimer m_lockTimer;

    QVariantList m_all;
    QVariantList m_filtered;
    int m_selectedIndex = -1;
    QString m_selectedId;
    QString m_searchQuery;
    QString m_filterMode = QStringLiteral("all");

    bool m_serviceRunning = false;
    bool m_requireVerificationAlways = true;
    bool m_omarchyPluginInstalled = false;
    bool m_locked = true;
    bool m_unlockBusy = false;
    int m_unlockTimeoutSeconds = 120;
    QString m_token;

    bool m_hasPendingRequest = false;
    QString m_pendingKind;
    QString m_pendingRpId;
    QString m_pendingUsername;
    QString m_lastErrorKey;
};
