import {describe, test, expect, beforeEach, vi} from 'vitest';
import {PlayersDrawing} from './PlayersDrawing.js';
import {Player} from '../handlers/PlayersHandler.js';

describe('PlayersDrawing', () => {
    let drawing;

    beforeEach(() => {
        drawing = new PlayersDrawing();
        // Mock canvas context with fillStyle tracking
        drawing.ctx = {
            save: vi.fn(),
            restore: vi.fn(),
            measureText: vi.fn(() => ({width: 50})),
            fillText: vi.fn(),
            beginPath: vi.fn(),
            arc: vi.fn(),
            fill: vi.fn(),
            stroke: vi.fn(),
            closePath: vi.fn(),
            moveTo: vi.fn(),
            lineTo: vi.fn(),
            quadraticCurveTo: vi.fn(),
        };
        drawing.fillStyles = [];
        Object.defineProperty(drawing.ctx, 'fillStyle', {
            get: () => drawing._fillStyle,
            set: (v) => { drawing._fillStyle = v; drawing.fillStyles.push(v); },
        });
        drawing._fillStyle = '#fff';
        // Stub geometry helpers
        drawing.getZoomLevel = () => 1;
        drawing.getCanvasScale = () => 1;
        drawing.getIconSizeMultiplier = () => 1;
        drawing.getCanvasCenter = () => ({x: 400, y: 300});
        drawing.getMarkerSize = (s) => s;
        drawing.getScaledSize = (s) => s;
        drawing.getScaledFontSize = (a, _b) => a;
        drawing.fontFamily = 'monospace';
        drawing.textColor = '#fff';
    });

    test('synthetic: invalidate draws each player at its interpolated position', () => {
        const players = [
            new Player(100, 200, 1, 'Alice', 'Guild1', 0, null, null, null),
            new Player(300, 400, 2, 'Bob', 'Guild2', 255, null, null, null),
        ];
        drawing.interpolate(players, 0, 0, 1);
        drawing.invalidate(drawing.ctx, players);

        expect(drawing.ctx.beginPath).toHaveBeenCalled();
        expect(drawing.ctx.arc).toHaveBeenCalled();
        expect(drawing.ctx.fillText).toHaveBeenCalled();
    });

    test('synthetic: invalidate with empty players list does not draw', () => {
        drawing.invalidate(drawing.ctx, []);
        expect(drawing.ctx.beginPath).not.toHaveBeenCalled();
    });

    test('synthetic: interpolateEntity converts world to relative position', () => {
        const player = new Player(100, 200, 1, 'Alice', 'Guild1', 0, null, null, null);
        drawing.interpolateEntity(player, 50, 50, 1);
        // hX = -posX + lpX = -100 + 50 = -50
        // hY = posY - lpY = 200 - 50 = 150
        expect(player.hX).toBe(-50);
        expect(player.hY).toBe(150);
    });

    test('synthetic: interpolateEntity interpolates between positions', () => {
        const player = new Player(100, 200, 1, 'Alice', 'Guild1', 0, null, null, null);
        player.hX = 100;
        player.hY = 200;
        drawing.interpolateEntity(player, 50, 50, 0.5);
        // target hX = -50, hY = 150; lerp(100, -50, 0.5) = 25
        // lerp(200, 150, 0.5) = 175
        expect(player.hX).toBeCloseTo(25, 5);
        expect(player.hY).toBeCloseTo(175, 5);
    });

    test('synthetic: invalidate colors hostile players red', () => {
        const hostile = new Player(0, 0, 1, 'Enemy', 'G', 255, null, null, null);
        drawing.interpolate([hostile], 0, 0, 1);
        drawing.invalidate(drawing.ctx, [hostile]);
        expect(drawing.ctx.fill).toHaveBeenCalled();
        // First fillStyle is the player circle color (red for hostile)
        expect(drawing.fillStyles[0]).toBe('#FF0000');
    });
});
