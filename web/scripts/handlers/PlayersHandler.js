import {CATEGORIES} from "../constants/LoggerConstants.js";
import zonesDatabase from "../data/ZonesDatabase.js";
import settingsSync from "../utils/SettingsSync.js";
import alertSound from "../utils/AlertSound.js";
import alertNotification from "../utils/AlertNotification.js";

const TRACKING_CAP = 100;

export class Player {
    constructor(posX, posY, id, nickname, guildName1, faction, allianceName, equipments, spells) {
        this.posX = posX;
        this.posY = posY;
        this.oldPosX = posX;
        this.oldPosY = posY;
        this.id = id;
        this.nickname = nickname;
        this.guildName = guildName1;
        this.allianceName = allianceName || null;
        this.faction = faction ?? 0; // 0=passive, 1-6=faction city, 255=hostile
        this.hX = 0;
        this.hY = 0;
        this.currentHealth = 0;
        this.initialHealth = 0;
        this.equipments = equipments || null;
        this.spells = spells || null;
        this.mounted = false;
        this.detectedAt = Date.now();
        this.lastUpdateTime = Date.now();
        this.hasPosition = false; // set true once a Move event delivers a real position
    }

    touch() {
        this.lastUpdateTime = Date.now();
    }

    setMounted(mounted) {
        this.mounted = mounted;
    }

    isHostile() {
        return this.faction === 255;
    }

    isPassive() {
        return this.faction === 0;
    }

    isFactionPlayer() {
        return this.faction >= 1 && this.faction <= 6;
    }

    // Equipment slots: 0=MainHand, 1=OffHand, 2=Head, 3=Armor, 4=Shoes, 5=Bag, 6=Cape, 7=Mount, 8=Potion, 9=Food
    getAverageItemPower() {
        // Safety check: ensure equipments is an array
        if (!this.equipments || !Array.isArray(this.equipments) || this.equipments.length === 0) {
            return null;
        }

        // Wait for database to load
        const itemsDB = window.itemsDatabase;
        if (!itemsDB) {
            return null; // Database not loaded yet
        }

        const combatSlots = this.equipments.filter((itemId, index) => {
            return (index <= 4 || index === 8) && itemId && itemId > 0;
        });

        if (combatSlots.length === 0) return null;

        // Lookup actual itempower from database
        let totalPower = 0;
        let validItems = 0;

        for (const itemId of combatSlots) {
            const item = itemsDB.getItemById(itemId);
            if (item && item.itempower > 0) {
                totalPower += item.itempower;
                validItems++;
            }
        }

        return validItems > 0 ? Math.round(totalPower / validItems) : null;
    }
}

export class PlayersHandler {
    constructor() {
        this.playersList = [];
        this.trails = new Map();
        this.localPlayer = new Player();
        this.localPlayerId = null; // tracked once we can match the local player in playersList
        this.lastFlashAt = 0;
        this.FLASH_DURATION_MS = 300;
        this.lastThreatSoundAt = -Infinity;
    }

    updatePlayerTrail(id, x, y) {
        const now = Date.now();
        let trail = this.trails.get(id);
        if (!trail) {
            trail = [];
            this.trails.set(id, trail);
        }
        trail.push({x, y, t: now});
        if (trail.length > 20) trail.shift();
    }

    cleanupStaleTrails(maxAgeMs = 300000) {
        const now = Date.now();
        for (const [id, trail] of this.trails) {
            while (trail.length > 0 && now - trail[0].t > maxAgeMs) trail.shift();
            if (trail.length === 0) this.trails.delete(id);
        }
    }

    playThreatSound() {
        const at = Date.now();
        const cooldown = settingsSync.getNumber('settingAlertSoundCooldown');
        const sinceLastMs = at - this.lastThreatSoundAt;
        if (sinceLastMs < cooldown) {
            window.logger?.debug(CATEGORIES.PLAYERS, 'ThreatSoundDropped', {sinceLastMs, cooldown});
            return;
        }
        this.lastThreatSoundAt = at;
        return alertSound.play();
    }

    triggerScreenFlash() {
        this.lastFlashAt = (typeof performance !== 'undefined' ? performance.now() : Date.now());
        if (typeof document === 'undefined') return;
        const flash = document.createElement('div');
        flash.className = 'fixed inset-0 bg-error/60 pointer-events-none z-[9999] transition-opacity duration-300';
        document.body.appendChild(flash);
        requestAnimationFrame(() => { flash.style.opacity = '0'; });
        setTimeout(() => flash.remove(), this.FLASH_DURATION_MS);
    }

    isIgnored({nickname, guildName, allianceName}, entries = settingsSync.getJSON('settingIgnoreList')) {
        if (!Array.isArray(entries) || entries.length === 0) return false;

        const identities = [nickname, guildName, allianceName]
            .filter(value => typeof value === 'string' && value.trim() !== '')
            .map(value => value.trim().toLowerCase());
        if (identities.length === 0) return false;

        return entries.some(entry =>
            typeof entry === 'string'
            && entry.trim() !== ''
            && identities.includes(entry.trim().toLowerCase())
        );
    }

    isPlayerThreat(faction, pvpType) {
        if (pvpType === 'safe') return false;
        if (pvpType === 'black') return true;
        if (pvpType === 'red' || pvpType === 'yellow') return faction === 255;
        return faction === 255;
    }

    updateItems(id, Parameters) {
        let equipment;
        try {
            equipment = Parameters[2];
        } catch (error) {
            window.logger?.warn(CATEGORIES.PLAYERS, 'UpdateItems_Failed', {
                playerId: id,
                error: error?.message
            });
            return;
        }

        if (!Array.isArray(equipment) || equipment.length === 0) {
            return;
        }

        const player = this.playersList.find(p => p.id === id);
        if (!player) return;

        player.equipments = equipment;
        player.touch();

        window.logger?.debug(CATEGORIES.PLAYERS, 'EquipmentUpdated', {
            playerId: id,
            nickname: player.nickname,
            slotCount: equipment.length
        });
    }

    handleNewPlayerEvent(id, Parameters) {
        const nickname = Parameters[1];
        const guildName = Parameters[8];
        const faction = Parameters[53] ?? 0; // 0=passive, 1-6=faction, 255=hostile
        const allianceName = Parameters[51] || null;
        const equipments = Parameters[40] || null;
        const spells = Parameters[43] || null;

        const hasAllianceName = Parameters[51] !== undefined;
        const hasFaction = Parameters[53] !== undefined;

        const existingPlayer = this.playersList.find(player => player.id === id);
        if (existingPlayer) {
            if (Array.isArray(equipments) && equipments.length > 0) {
                existingPlayer.equipments = equipments;
            }
            if (Array.isArray(spells) && spells.length > 0) {
                existingPlayer.spells = spells;
            }
            if (nickname !== undefined) existingPlayer.nickname = nickname;
            if (guildName !== undefined) existingPlayer.guildName = guildName;
            if (hasAllianceName) existingPlayer.allianceName = allianceName;
            if (hasFaction) existingPlayer.faction = faction;
            existingPlayer.touch();
            this.updatePlayerTrail(id, existingPlayer.posX, existingPlayer.posY);
        } else if (this.playersList.length < TRACKING_CAP) {
            // MITM-decrypted spawn position (Parameters[4]/[5] on NewCharacter)
            // when available; otherwise the player starts at (0,0) and gains a
            // real position on the first Move event.
            const posX = typeof Parameters[4] === 'number' ? Parameters[4] : 0;
            const posY = typeof Parameters[5] === 'number' ? Parameters[5] : 0;
            const player = new Player(posX, posY, id, nickname, guildName, faction, allianceName, equipments, spells);
            if (typeof Parameters[4] === 'number' && typeof Parameters[5] === 'number') {
                player.hasPosition = true;
            }
            this.playersList.push(player);
            this.updatePlayerTrail(id, player.posX, player.posY);
        }

        const pvpType = zonesDatabase.getPvpType(window.currentMapId);
        const ignored = this.isIgnored({nickname, guildName, allianceName});
        const isThreat = this.isAlertThreat(id);

        window.logger?.info(CATEGORIES.PLAYERS, 'PlayerDetected', {
            id,
            nickname,
            guild: guildName,
            alliance: allianceName,
            faction,
            pvpType,
            ignored,
            isThreat,
            playersCount: this.playersList.length
        });

        this.triggerHostileAlert(id);

        return 2;
    }

    handleMountedPlayerEvent(id, parameters) {
        let ten = parameters[10];

        let mounted = parameters[11];

        if (mounted == "true" || mounted == true) {
            this.updatePlayerMounted(id, true);
        } else if (ten == "-1") {
            this.updatePlayerMounted(id, true);
        } else {
            this.updatePlayerMounted(id, false);
        }
    }

    updateLocalPlayerNextPosition(_posX, _posY) {
        // TODO: Implement update local player next position
        throw new Error('Not implemented');
    }

    updatePlayerMounted(id, mounted) {
        const player = this.playersList.find(p => p.id === id);
        if (player) {
            player.setMounted(mounted);
            player.touch();
        }
    }

    removePlayer(id) {
        this.playersList = this.playersList.filter(player => player.id !== id);
    }

    updateLocalPlayerPosition(posX, posY) {
        this.localPlayer.posX = posX;
        this.localPlayer.posY = posY;

        // Try to match the local player against an entry in playersList so we can
        // use their continuously-updated position (from Move events) for distance
        // calculations instead of the stale join-time position.
        if (this.localPlayerId === null) {
            const match = this.playersList.find(p =>
                p.posX === posX && p.posY === posY
            );
            if (match) this.localPlayerId = match.id;
        }
    }

    updatePlayerPosition(id, posX, posY) {
        const player = this.playersList.find(p => p.id === id);
        if (player) {
            player.posX = posX;
            player.posY = posY;
            player.hasPosition = true;
            player.touch();
        }
    }

    UpdatePlayerHealth(Parameters) {
        // 🐛 DEBUG: Log player health updates
        const allParams = {};
        for (let key in Parameters) {
            if (Parameters.hasOwnProperty(key)) {
                allParams[`param[${key}]`] = Parameters[key];
            }
        }

        window.logger?.debug(CATEGORIES.PLAYERS, 'health_update_detail', {
            playerId: Parameters[0],
            params2_currentHP: Parameters[2],
            params3_maxHP: Parameters[3],
            hpPercentage: Parameters[3] ? Math.round((Parameters[2] / Parameters[3]) * 100) + '%' : 'N/A',
            allParameters: allParams,
            parameterCount: Object.keys(Parameters).length
        });

        const uPlayer = this.playersList.find(player => player.id === Parameters[0]);

        if (!uPlayer) return;

        uPlayer.currentHealth = Parameters[2];
        uPlayer.initialHealth = Parameters[3];
        uPlayer.touch();
    }

    UpdatePlayerLooseHealth(Parameters) {
        const uPlayer = this.playersList.find(player => player.id === Parameters[0]);

        if (!uPlayer) return;

        uPlayer.currentHealth = Parameters[3];
        uPlayer.touch();
    }

    Clear() {
        this.playersList = [];
        this.trails.clear();
        this.alreadyIgnoredPlayers = [];
    }

    updatePlayerFaction(id, newFaction) {
        const player = this.playersList.find(p => p.id === id);
        if (!player) return;

        const wasHostile = player.isHostile();
        player.faction = newFaction;
        player.touch();

        // Trigger alert if player BECAME hostile
        if (!wasHostile && player.isHostile() && this.triggerHostileAlert(id)) {
            window.logger?.info(CATEGORIES.PLAYERS, 'PlayerBecameHostile', {
                id: player.id,
                nickname: player.nickname,
                faction: player.faction
            });
        }
    }

    isAlertThreat(id) {
        if (!settingsSync.getBool('settingPlayersDetect')) return false;
        const mapId = window.currentMapId;
        if (!mapId) return false;
        const player = this.playersList.find(p => p.id === id);
        if (!player || this.isIgnored(player)) return false;
        return this.isPlayerThreat(player.faction, zonesDatabase.getPvpType(mapId));
    }

    triggerHostileAlert(id) {
        if (!this.isAlertThreat(id)) return false;

        if (settingsSync.getBool('settingAlertFlash')) {
            this.triggerScreenFlash();
        }

        if (settingsSync.getBool('settingAlertSound')) {
            this.playThreatSound();
        }

        const player = this.playersList.find(p => p.id === id);
        if (player) {
            const pvpType = zonesDatabase.getPvpType(window.currentMapId);
            const zoneName = zonesDatabase.getZoneName(window.currentMapId);
            alertNotification.show(
                'OpenRadar – Threat Terdeteksi',
                `${player.nickname} di ${zoneName || window.currentMapId} (${pvpType || '?'})`
            );
        }
        return true;
    }

    /**
     * Remove players not updated for a given time period
     * @param {number} maxAgeMs - Maximum age in milliseconds (default: 5 minutes for players)
     * @returns {number} - Number of players removed
     */
    cleanupStaleEntities(maxAgeMs = 300000) {
        const now = Date.now();
        const before = this.playersList.length;

        this.playersList = this.playersList.filter(player =>
            (now - player.lastUpdateTime) < maxAgeMs
        );

        const removed = before - this.playersList.length;
        if (removed > 0) {
            window.logger?.debug(CATEGORIES.PLAYERS, 'cleanup', {removed, maxAgeMs});
        }
        return removed;
    }

    /**
     * Enforce maximum list size (already enforced in handleNewPlayerEvent, but this is explicit)
     * @param {number} maxSize - Maximum players (default: 50)
     * @returns {number} - Number of players removed
     */
    enforceMaxSize(maxSize = 50) {
        if (this.playersList.length <= maxSize) return 0;

        // Sort by lastUpdateTime (oldest first) and keep newest
        this.playersList.sort((a, b) => b.lastUpdateTime - a.lastUpdateTime);
        const removed = this.playersList.length - maxSize;
        this.playersList = this.playersList.slice(0, maxSize);

        window.logger?.debug(CATEGORIES.PLAYERS, 'max_size_enforced', {removed});
        return removed;
    }

    /**
     * Get current list size for monitoring
     * @returns {number}
     */
    getSize() {
        return this.playersList.length;
    }

    /**
     * Get filtered players based on type settings (zone-aware)
     * In blackzone, ALL players are threats - filter uses showDangerous setting
     * Also drops players without a live position (fresh spawns at 0,0) and
     * players outside the nearby radius setting, to bound memory and draw cost.
     * @returns {Player[]} - Filtered list of players
     */
    getFilteredPlayers() {
        const showPassive = settingsSync.getBool('settingPlayersPassive');
        const showFaction = settingsSync.getBool('settingPlayersFaction');
        const showDangerous = settingsSync.getBool('settingPlayersHostile');
        const nearbyRadius = settingsSync.getNumber('settingPlayersNearbyRadius');

        const pvpType = zonesDatabase.getPvpType(window.currentMapId);

        // Use the local player's continuously-updated position from playersList
        // (updated on every Move event) instead of the stale join-time position
        // stored in this.localPlayer.
        let localX = this.localPlayer.posX;
        let localY = this.localPlayer.posY;
        if (this.localPlayerId !== null) {
            const lp = this.playersList.find(p => p.id === this.localPlayerId);
            if (lp) {
                localX = lp.posX;
                localY = lp.posY;
            }
        }

        const dx = (x, y) => Math.sqrt((x - localX) ** 2 + (y - localY) ** 2);

        return this.playersList.filter(player => {
            // Only draw players that have received a real Move position.
            // Fresh spawns (NewCharacter only) start at 0,0 with no position.
            if (!player.hasPosition) return false;

            // Respect the nearby radius so distant players don't consume RAM/draw cycles.
            if (nearbyRadius > 0 && dx(player.posX, player.posY) > nearbyRadius) return false;

            // In blackzone, ALL players are threats - use showDangerous setting
            if (pvpType === 'black') {
                return showDangerous;
            }

            // In other zones, filter based on player's internal faction
            if (player.isPassive()) return showPassive;
            if (player.isFactionPlayer()) return showFaction;
            return showDangerous;
        });
    }

    getPlayersByType() {
        const max = settingsSync.getNumber('settingPlayersMaxDisplayed');
        const showPassive = settingsSync.getBool('settingPlayersPassive');
        const showFaction = settingsSync.getBool('settingPlayersFaction');
        const showDangerous = settingsSync.getBool('settingPlayersHostile');
        const pvpType = zonesDatabase.getPvpType(window.currentMapId);

        // Categorize all tracked players by type and apply the boolean type filters.
        // Position/distance filtering is applied in getFilteredPlayers() for rendering.
        const byType = { hostile: [], faction: [], passive: [] };

        for (const player of this.playersList) {
            let keep;
            if (pvpType === 'black') {
                keep = showDangerous;
            } else if (player.isPassive()) {
                keep = showPassive;
            } else if (player.isFactionPlayer()) {
                keep = showFaction;
            } else {
                keep = showDangerous;
            }
            if (!keep) continue;
            if (pvpType === 'black') {
                byType.hostile.push(player);
            } else if (player.isPassive()) {
                byType.passive.push(player);
            } else if (player.isFactionPlayer()) {
                byType.faction.push(player);
            } else {
                byType.hostile.push(player);
            }
        }

        return {
            hostile: byType.hostile.slice(0, max),
            faction: byType.faction.slice(0, max),
            passive: byType.passive.slice(0, max)
        };
    }

    /**
     * Get players for PiP detection mode - prioritizes Enemy Faction & Hostile,
     * excludes Passive players. Respects individual type settings.
     * @returns {Player[]} - Hostile and faction players only
     */
    getPipPlayers() {
        const byType = this.getPlayersByType();
        return [...byType.hostile, ...byType.faction];
    }

    getThreatPlayers() {
        if (!settingsSync.getBool('settingPlayersDetect')) return [];
        const pvpType = zonesDatabase.getPvpType(window.currentMapId);
        const entries = settingsSync.getJSON('settingIgnoreList');
        return this.playersList.filter(p => this.isPlayerThreat(p.faction, pvpType) && !this.isIgnored(p, entries));
    }
}