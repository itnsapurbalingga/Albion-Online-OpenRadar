import {CATEGORIES} from '../constants/LoggerConstants.js';
import settingsSync from './SettingsSync.js';

export class AlertNotification {
    constructor() {
        this.permissionRequested = false;
    }

    async show(title, body) {
        if (!settingsSync.getBool('settingAlertNotification')) return;
        if (typeof Notification === 'undefined') return;

        if (Notification.permission === 'granted') {
            this._display(title, body);
        } else if (Notification.permission !== 'denied' && !this.permissionRequested) {
            this.permissionRequested = true;
            try {
                const permission = await Notification.requestPermission();
                if (permission === 'granted') {
                    this._display(title, body);
                } else {
                    window.logger?.warn(CATEGORIES.PLAYERS, 'NotificationPermissionDenied', {permission});
                }
            } catch (err) {
                window.logger?.warn(CATEGORIES.PLAYERS, 'NotificationRequestFailed', {error: err?.message});
            }
        }
    }

    _display(title, body) {
        new Notification(title, {
            body,
            icon: '/images/favicon.ico',
            tag: 'openradar-threat',
            renotify: true,
        });
        window.logger?.debug(CATEGORIES.PLAYERS, 'ThreatNotificationShown', {title, body});
    }
}

export default new AlertNotification();
