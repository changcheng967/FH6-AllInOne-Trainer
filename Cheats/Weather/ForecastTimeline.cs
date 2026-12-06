using System;
using System.Collections.Generic;
using FH6Mod.Cheats.RuntimeHook;

namespace FH6Mod.Cheats.Weather;

/// <summary>
/// Shared access to the weather manager's forecast timeline (v6.440.853.0).
///
/// In free roam the weather manager WM plays a forecast script whose player TL rewrites the
/// time of day and all six weather intensities every frame. The game's own pause for it
/// (used by its console/script time and weather commands) is: if byte [WM+allow] != 0 then
/// byte [TL+0] = 1. While paused, nothing overwrites the clock, and the weather manager
/// applies its direct-control overrides every frame instead.
///
/// Both Time of Day and Weather need the pause, so it is reference-counted by owner: the
/// timeline resumes only when the last owner releases it.
///
/// Safety: if [WM+allow] == 0 the game never pauses, and a paused timeline in that state is
/// torn down for good by the weather manager — so Acquire refuses instead.
/// </summary>
public sealed class ForecastTimeline
{
    // "Weather script drives time" check: push rbx ; sub rsp,20 ; mov rbx,[WM global] ; ... ;
    // cmp dword [rbx+modeOff],1 ; jne ; cmp qword [rbx+playerOff],0 ; je
    private const string SigScriptMode = "40 53 48 83 EC 20 48 8B 1D ? ? ? ? 48 85 DB 74 ? 48 8B CB E8 ? ? ? ? 84 C0 75 ? 83 BB ? ? ? ? 01 75 ? 48 83 BB ? ? ? ? 00 74";
    private const int ModeGlobalDisp = 9, ModeModeOff = 0x20, ModePlayerOff = 0x2A;

    // The game's own timeline pause: cmp byte [rcx+allowOff],0 ; je ; mov rax,[rcx+playerOff] ; mov byte [rax],1 ; ret
    private const string SigPause = "80 B9 ? ? ? ? 00 74 0A 48 8B 81 ? ? ? ? C6 00 01 C3";
    private const int PauseAllowOff = 2, PausePlayerOff = 12;

    private const int OffTimelineKeys = 0x28;   // TL+0x28: keyframe stream (0 = no script loaded)

    private readonly RuntimeHookEngine _engine;
    private readonly object _lock = new();
    private readonly HashSet<string> _owners = new(StringComparer.Ordinal);

    private bool _resolved;
    private ulong _wmGlobal;
    private int _offMode, _offPlayer, _offAllow;
    private ulong _pausedPlayer;
    private byte _savedPause = 0xFF;

    public ForecastTimeline(RuntimeHookEngine engine) => _engine = engine;

    /// <summary>Address of the global that holds the weather manager pointer.</summary>
    public ulong ManagerGlobal => _wmGlobal;

    public bool Resolve(out string? error)
    {
        error = null;
        lock (_lock)
        {
            if (_resolved) return true;
            var module = _engine.ReadModuleBytesPublic();
            if (module.Length == 0) { error = "Could not read the game module."; return false; }
            var mb = _engine.MainBase;
            ulong Rip(int dispOff) => (ulong)((long)mb + dispOff + 4 + BitConverter.ToInt32(module, dispOff));
            int Unique(string sig, string what)
            {
                var pat = Pattern.Parse(sig);
                int m = -1, c = 0;
                foreach (var off in Pattern.FindAll(module, pat, 4)) { c++; if (m < 0) m = off; }
                if (c == 1) return m;
                _engine.LogPublic(c == 0 ? $"Forecast: {what} not found in this game build." : $"Forecast: {what} matched {c} sites — refusing to guess.");
                return -1;
            }
            var mode = Unique(SigScriptMode, "weather-timeline mode check");
            var pause = Unique(SigPause, "weather-timeline pause");
            if (mode < 0 || pause < 0)
            { error = "The weather-timeline code was not found in this game build — needs an update for this version."; return false; }
            var wmGlobal = Rip(mode + ModeGlobalDisp);
            var offMode = BitConverter.ToInt32(module, mode + ModeModeOff);
            var offPlayer = BitConverter.ToInt32(module, mode + ModePlayerOff);
            var offPlayer2 = BitConverter.ToInt32(module, pause + PausePlayerOff);
            var offAllow = BitConverter.ToInt32(module, pause + PauseAllowOff);
            if (!_engine.IsInModule(wmGlobal) || offPlayer != offPlayer2 || offMode is <= 0 or > 0x2000 || offPlayer is <= 0 or > 0x2000
                || offAllow is <= 0 or > 0x2000)
            {
                error = $"Weather-timeline offsets do not line up (mode 0x{offMode:X}, timeline 0x{offPlayer:X}/0x{offPlayer2:X}, allow 0x{offAllow:X}) — refusing.";
                _engine.LogPublic(error);
                return false;
            }
            _wmGlobal = wmGlobal; _offMode = offMode; _offPlayer = offPlayer; _offAllow = offAllow;
            _resolved = true;
            _engine.LogPublic($"Forecast: resolved weather manager [0x{wmGlobal:X}] mode +0x{offMode:X}, timeline +0x{offPlayer:X}, pause-allowed +0x{offAllow:X}");
            return true;
        }
    }

    /// <summary>Current weather manager, or 0.</summary>
    public ulong Manager()
    {
        if (!_resolved) return 0;
        var wm = _engine.ReadUInt64Public(_wmGlobal);
        return IsPtr(wm) ? wm : 0;
    }

    /// <summary>The forecast timeline currently driving time and weather, or 0 when none is.</summary>
    public ulong ActiveTimeline()
    {
        var wm = Manager();
        if (wm == 0) return 0;
        if (_engine.ReadInt32Public(wm + (ulong)_offMode) != 1) return 0;
        var player = _engine.ReadUInt64Public(wm + (ulong)_offPlayer);
        if (!IsPtr(player)) return 0;
        if (!IsPtr(_engine.ReadUInt64Public(player + OffTimelineKeys))) return 0;
        return player;
    }

    /// <summary>True when no timeline is running (none active, or it is paused).</summary>
    public bool IsQuiet()
    {
        var tl = ActiveTimeline();
        return tl == 0 || ReadByte(tl) == 1;
    }

    public ulong PausedTimeline => _pausedPlayer;

    /// <summary>
    /// Registers <paramref name="owner"/> and makes sure the timeline is paused (or absent).
    /// <paramref name="timelineActive"/> tells whether a timeline exists and was paused.
    /// </summary>
    public bool Acquire(string owner, out bool timelineActive, out string? error)
    {
        error = null;
        timelineActive = false;
        lock (_lock)
        {
            if (!Resolve(out error)) return false;
            var tl = ActiveTimeline();
            if (tl == 0) { _owners.Add(owner); return true; }
            var wm = Manager();
            var allow = ReadByte(wm + (ulong)_offAllow);
            if (allow != 1)
            {
                error = "The game's weather schedule can't be paused in this mode. Try again in normal free roam.";
                _engine.LogPublic($"Forecast: refusing to pause for {owner} — pause-allowed byte is {allow}");
                return false;
            }
            if (_pausedPlayer != tl)
            {
                _pausedPlayer = tl;
                var b = ReadByte(tl);
                _savedPause = b > 1 ? (byte)0 : b;
            }
            if (ReadByte(tl) != 1) _engine.WriteBytesPublic(tl, [1]);   // exactly what the game's own pause does
            _owners.Add(owner);
            timelineActive = true;
            return true;
        }
    }

    /// <summary>Unregisters <paramref name="owner"/>; resumes the timeline when nobody needs the pause any more.</summary>
    public void Release(string owner)
    {
        lock (_lock)
        {
            _owners.Remove(owner);
            if (_owners.Count > 0 || _pausedPlayer == 0) return;
            try
            {
                if (ActiveTimeline() == _pausedPlayer)
                {
                    _engine.WriteBytesPublic(_pausedPlayer, [_savedPause == 1 ? (byte)1 : (byte)0]);
                    _engine.LogPublic("Forecast: weather schedule resumed");
                }
            }
            catch { /* game gone */ }
            _pausedPlayer = 0; _savedPause = 0xFF;
        }
    }

    public void Reset()
    {
        lock (_lock)
        {
            _resolved = false; _wmGlobal = 0; _owners.Clear(); _pausedPlayer = 0; _savedPause = 0xFF;
        }
    }

    private static bool IsPtr(ulong v) => v >= 0x10000 && v <= 0x0000_7FFF_FFFF_FFFF;
    private byte ReadByte(ulong a) { var b = _engine.ReadBytesPublic(a, 1); return b.Length == 1 ? b[0] : (byte)0xFF; }
}
