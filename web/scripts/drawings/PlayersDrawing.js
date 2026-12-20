import {DrawingUtils} from "../utils/DrawingUtils.js";

/**
 * PLAYER_LOCATIONS_MITM — mapping of Albion Photon events to player locations.
 *
 * When the Photon MITM proxy (internal/mitm) is active, it decrypts the
 * XOR-wrapped position floats and injects them into Parameters[4] (posX) and
 * Parameters[5] (posY) of position events. Without MITM the raw floats stay
 * XOR-encrypted inside the event payload buffer and cannot be recovered
 * passively — this module reports them as unavailable rather than fabricating
 * (0,0) positions.
 *
 * Event shape from the WebSocket batch:
 *
 *   { code: "event", dictionary: { code: <eventCode>, parameters: {...} } }
 *
 * Parameters are keyed by string ("0", "1", "4", "5", ...).
 */

/** Photon event codes that carry MITM-decrypted player positions. */
export const PLAYER_LOCATIONS_MITM_EVENT_MOVE = 3;        // Move
export const PLAYER_LOCATIONS_MITM_EVENT_NEW_CHARACTER = 29; // NewCharacter (spawn)

/** Parameter indexes injected by the MITM position decrypter (position.go). */
export const PLAYER_LOCATIONS_MITM_PARAM_PLAYER_ID = 0;
export const PLAYER_LOCATIONS_MITM_PARAM_POS_X = 4;
export const PLAYER_LOCATIONS_MITM_PARAM_POS_Y = 5;

/**
 * Normalize a WebSocket event parameter table into a plain object indexed by
 * numeric parameter index. Handles objects with string keys, Maps, and arrays.
 *
 * @param {object|Map|array|null|undefined} parameters
 * @returns {object|null}
 */
function normalizeParameters(parameters) {
    if (parameters == null) return null;
    if (typeof parameters === 'object' && !Array.isArray(parameters)
        && !(parameters instanceof Map)) {
        const out = {};
        for (const key of Object.keys(parameters)) {
            const n = Number(key);
            if (Number.isInteger(n)) out[n] = parameters[key];
        }
        return out;
    }
    if (parameters instanceof Map) {
        const out = {};
        for (const [key, value] of parameters) {
            const n = typeof key === 'number' ? key : Number(key);
            if (Number.isInteger(n)) out[n] = value;
        }
        return out;
    }
    if (Array.isArray(parameters)) {
        const out = {};
        for (let i = 0; i < parameters.length; i++) out[i] = parameters[i];
        return out;
    }
    return null;
}

/**
 * Map a single photon event to a player location when MITM-decrypted
 * coordinates are available (Parameters[4]/[5]). Only Move (3) and
 * NewCharacter (29) events are considered.
 *
 * @param {number} eventCode
 * @param {object|Map|array} parameters
 * @returns {{playerId:number, x:number, y:number, eventCode:number}|null}
 */
export function mapPlayerLocation(eventCode, parameters) {
    if (eventCode !== PLAYER_LOCATIONS_MITM_EVENT_MOVE
        && eventCode !== PLAYER_LOCATIONS_MITM_EVENT_NEW_CHARACTER) {
        return null;
    }
    const p = normalizeParameters(parameters);
    if (p == null) return null;

    const playerId = p[PLAYER_LOCATIONS_MITM_PARAM_PLAYER_ID];
    if (typeof playerId !== 'number' || !Number.isFinite(playerId)) {
        return null;
    }

    const posX = p[PLAYER_LOCATIONS_MITM_PARAM_POS_X];
    const posY = p[PLAYER_LOCATIONS_MITM_PARAM_POS_Y];
    if (typeof posX === 'number' && typeof posY === 'number'
        && Number.isFinite(posX) && Number.isFinite(posY)) {
        return {playerId, x: posX, y: posY, eventCode};
    }

    // Encrypted-only traffic without MITM: no usable position. Do not synthesize (0,0).
    return null;
}

export class PlayersDrawing extends DrawingUtils {
    constructor() {
        super();
        this.itemsInfo = {};
    }

    updateItemsInfo(newData) {
        this.itemsInfo = newData;
    }

    interpolate(players, lpX, lpY, t) {
        for (const playerOne of players) {
            this.interpolateEntity(playerOne, lpX, lpY, t);
        }
    }

    invalidate(context, players) {
        // Players are rendered at their live positions. When the Photon MITM
        // proxy is active, positions are decrypted server-side via
        // PLAYER_LOCATIONS_MITM (XorCode from KeySync, XOR-encrypted floats in
        // events 3 and 29) and delivered via Parameters[4]/[5]. Without MITM,
        // positions remain XOR-encrypted and players render at (0,0) as before.
        if (!context || !players || players.length === 0) return;

        for (const playerOne of players) {
            const point = this.transformPoint(playerOne.hX, playerOne.hY);

            // Color by faction: hostile=red, faction=yellow, passive=green
            let color = "#4169E1"; // blue fallback
            if (playerOne.isHostile()) color = "#FF0000"; // red
            else if (playerOne.isFactionPlayer()) color = "#FFD700"; // gold
            else if (playerOne.isPassive()) color = "#00FF00"; // green

            const size = this.getMarkerSize(8);
            this.drawFilledCircle(context, point.x, point.y, size, color);

            // Draw player name below the marker
            const nameY = point.y + this.getScaledSize(14);
            this.drawText(point.x, nameY, playerOne.nickname || String(playerOne.id), context);

            // Draw distance indicator
            const distanceGameUnits = this.calculateDistance(playerOne.hX, playerOne.hY, 0, 0);
            this.drawDistanceIndicator(context, point.x, point.y, distanceGameUnits);
        }
    }
}
