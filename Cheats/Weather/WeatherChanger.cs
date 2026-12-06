using System;
using System.Threading;
using FH6Mod.Cheats.RuntimeHook;

namespace FH6Mod.Cheats.Weather;

/// <summary>
/// Live weather control through the game's own direct-weather-control block (v6.440.853.0).
///
/// RE (decrypted dump, adversarially verified):
///   * The weather manager WM holds the live intensities (all 0..1 floats): clouds/atmospheric
///     wetness +0x18, road/environment wetness +0x34, rain/precipitation +0x50, wind +0xD4,
///     storm +0xE4, lightning +0x28.
///   * While the forecast timeline plays, it rewrites all of them every frame. While it is
///     paused, WM::Update instead runs the non-timeline step, which copies a built-in override
///     block into the live values every frame: flag/value pairs clouds +0x104/+0x108, lightning
///     +0x10C/+0x110, wetness +0x116/+0x118, rain +0x11C/+0x120, wind +0x12C/+0x130, storm
///     +0x134/+0x138. That block is what the game's own SetWeatherOverrides fills for scripted
///     events. Range clamps (+0x14C rain-by-clouds, +0x14D clouds, +0x14E lightning, +0x14F wet
///     floor, +0x150 storm) and an expiry timer (+0x152) can undo the overrides, so they are off
///     while the trainer holds weather.
///   * So the whole feature is data writes: pause the timeline (shared with Time of Day), write
///     values then flags, re-assert a few times per second. Release clears the flags, copies the
///     live values into the "desired" fields so nothing jumps, restores the clamp bytes and lets
///     the timeline run again.
///
/// The layout is fingerprinted against the game's own override-applier code at runtime: every
/// offset used here must appear in it exactly as expected, or the feature refuses.
/// </summary>
public sealed class WeatherChanger : IDisposable
{
    // live values
    private const int OffClouds = 0x18, OffCloudsAux = 0x20, OffCloudsTarget = 0x1C;
    private const int OffWetness = 0x34;
    private const int OffRain = 0x50, OffRainTarget = 0x38;
    private const int OffWind = 0xD4, OffWindTarget = 0xD8;
    private const int OffStorm = 0xE4;
    // override block (flag byte, value float)
    private const int FlagClouds = 0x104, ValClouds = 0x108;
    private const int FlagWetness = 0x116, ValWetness = 0x118;
    private const int FlagRain = 0x11C, ValRain = 0x120;
    private const int FlagWind = 0x12C, ValWind = 0x130;
    private const int ClampFirst = 0x14C, ClampCount = 6;   // 0x14C..0x151
    private const int Expiry = 0x152;

    // Fingerprints: the game's non-timeline override applier and the clamp/expiry checks.
    private const string SigApplier = "48 89 5C 24 18 57 48 83 EC 70 80 B9 04 01 00 00 00 49 8B F8";
    private static readonly string[] ApplierSnippets =
    [
        "8B 81 08 01 00 00 89 41 18",                                        // clouds: [wm+0x18] = [wm+0x108]
        "80 BB 16 01 00 00 00 74 ? 8B 83 18 01 00 00 89 07",                  // wetness: flag 0x116, value 0x118
        "80 BB 1C 01 00 00 00",                                              // rain flag 0x11C
        "8B 83 20 01 00 00 89 43 50 E8",                                     // rain: [wm+0x50] = [wm+0x120]
        "80 BB 2C 01 00 00 00",                                              // wind flag 0x12C
        "8B 83 30 01 00 00 89 83 D4 00 00 00",                               // wind: [wm+0xD4] = [wm+0x130]
        "80 BB 34 01 00 00 00 74 ? 8B 83 38 01 00 00 89 83 E4 00 00 00",     // storm (read-back only)
    ];
    private static readonly string[] ClampSnippets =
    [
        "80 ? 4C 01 00 00 00", "80 ? 4D 01 00 00 00", "80 ? 4E 01 00 00 00",
        "80 ? 4F 01 00 00 00", "80 ? 50 01 00 00 00", "80 ? 52 01 00 00 00",
    ];
    private const string Owner = "Weather";

    public sealed record WeatherState(float Rain, float Wetness, float Atmosphere, float Wind, float Storm, bool Held);

    private readonly RuntimeHookEngine _engine;
    private readonly ForecastTimeline _timeline;
    private readonly object _lock = new();
    private readonly Timer _timer;
    private int _busy;

    private bool _verified;
    private bool _held;
    private ulong _heldManager;
    private float _rain, _wetness, _clouds, _wind;
    private byte[]? _savedClamps;
    private DateTime _lastLogUtc = DateTime.MinValue;

    public WeatherChanger(RuntimeHookEngine engine, ForecastTimeline timeline)
    {
        _engine = engine;
        _timeline = timeline;
        _timer = new Timer(Tick, null, 250, 250);
    }

    public bool IsHeld => _held;

    public WeatherState? ReadState()
    {
        lock (_lock)
        {
            if (!_engine.IsAttached || !Verify(out _)) return null;
            var wm = _timeline.Manager();
            if (wm == 0) return null;
            return new WeatherState(F(wm + OffRain), F(wm + OffWetness), F(wm + OffClouds), F(wm + OffWind), F(wm + OffStorm), _held);
        }
    }

    public bool SetState(float rain, float wetness, float atmosphere, float wind, out string? error)
    {
        error = null;
        lock (_lock)
        {
            if (!_engine.IsAttached) { error = "Not attached."; return false; }
            if (!Verify(out error)) return false;
            var wm = _timeline.Manager();
            if (wm == 0) { error = "The weather system isn't loaded yet — drive in free roam, then try again."; return false; }
            if (!_timeline.Acquire(Owner, out var paused, out error)) return false;
            if (_heldManager != wm) { _savedClamps = null; }
            _savedClamps ??= _engine.ReadBytesPublic(wm + ClampFirst, ClampCount);
            _rain = Clamp01(rain); _wetness = Clamp01(wetness); _clouds = Clamp01(atmosphere); _wind = Clamp01(wind);
            Write(wm, immediate: true);
            _held = true;
            _heldManager = wm;
            _engine.LogPublic($"Weather: holding rain={_rain:0.00} wetness={_wetness:0.00} clouds={_clouds:0.00} wind={_wind:0.00} " +
                              $"(manager 0x{wm:X}, {(paused ? "forecast paused" : "no forecast running")})");
            return true;
        }
    }

    /// <summary>Gives weather back to the game's forecast.</summary>
    public bool Release(out string? error)
    {
        error = null;
        lock (_lock)
        {
            if (!_held) return true;
            _held = false;
            try
            {
                var wm = _timeline.Manager();
                if (wm != 0 && wm == _heldManager)
                {
                    foreach (var flag in new[] { FlagClouds, FlagWetness, FlagRain, FlagWind })
                        _engine.WriteBytesPublic(wm + (ulong)flag, [0]);
                    // "desired = current" so the game's random walk continues from here instead of jumping
                    Copy(wm, OffClouds, OffCloudsTarget);
                    Copy(wm, OffRain, OffRainTarget);
                    Copy(wm, OffWind, OffWindTarget);
                    if (_savedClamps is { Length: ClampCount })
                        _engine.WriteBytesPublic(wm + ClampFirst, _savedClamps);
                }
                _engine.LogPublic("Weather: released, forecast takes over again");
            }
            catch (Exception ex) { error = ex.Message; }
            finally
            {
                _timeline.Release(Owner);
                _heldManager = 0; _savedClamps = null;
            }
            return error is null;
        }
    }

    public void Reset()
    {
        lock (_lock) { _verified = false; _held = false; _heldManager = 0; _savedClamps = null; }
    }

    public void Dispose() => _timer.Dispose();

    // ------------------------------------------------------------------------------------

    private void Write(ulong wm, bool immediate)
    {
        // values first, then flags (a torn read applies the old value for one frame at most)
        _engine.WriteBytesPublic(wm + ValClouds, BitConverter.GetBytes(_clouds));
        _engine.WriteBytesPublic(wm + ValWetness, BitConverter.GetBytes(_wetness));
        _engine.WriteBytesPublic(wm + ValRain, BitConverter.GetBytes(_rain));
        _engine.WriteBytesPublic(wm + ValWind, BitConverter.GetBytes(_wind));
        foreach (var flag in new[] { FlagClouds, FlagWetness, FlagRain, FlagWind })
            _engine.WriteBytesPublic(wm + (ulong)flag, [1]);
        _engine.WriteBytesPublic(wm + ClampFirst, new byte[ClampCount]);   // range clamps off while holding
        _engine.WriteBytesPublic(wm + Expiry, [0]);                         // no auto-expiry
        if (immediate)
        {
            _engine.WriteBytesPublic(wm + OffClouds, BitConverter.GetBytes(_clouds));
            _engine.WriteBytesPublic(wm + OffCloudsAux, BitConverter.GetBytes(0f));
            _engine.WriteBytesPublic(wm + OffWetness, BitConverter.GetBytes(_wetness));
            _engine.WriteBytesPublic(wm + OffRain, BitConverter.GetBytes(_rain));
            _engine.WriteBytesPublic(wm + OffWind, BitConverter.GetBytes(_wind));
        }
    }

    private void Tick(object? state)
    {
        if (!_held || Interlocked.Exchange(ref _busy, 1) == 1) return;
        try
        {
            lock (_lock)
            {
                if (!_held || !_engine.IsAttached) return;
                var wm = _timeline.Manager();
                if (wm == 0) return;
                var needPause = !_timeline.IsQuiet();
                var drift = Math.Abs(F(wm + OffRain) - _rain) > 0.01f || Math.Abs(F(wm + OffClouds) - _clouds) > 0.01f
                            || Math.Abs(F(wm + OffWind) - _wind) > 0.01f || Math.Abs(F(wm + OffWetness) - _wetness) > 0.01f;
                if (wm != _heldManager) { _savedClamps = _engine.ReadBytesPublic(wm + ClampFirst, ClampCount); _heldManager = wm; }
                if (needPause) _timeline.Acquire(Owner, out _, out _);
                if ((needPause || drift) && (DateTime.UtcNow - _lastLogUtc).TotalSeconds >= 5)
                {
                    _engine.LogPublic($"Weather: re-applying hold (forecastRunning={needPause}, drift={drift}, rain={F(wm + OffRain):0.00}, clouds={F(wm + OffClouds):0.00})");
                    _lastLogUtc = DateTime.UtcNow;
                }
                Write(wm, immediate: needPause || drift);
            }
        }
        catch { /* never let a timer tick throw */ }
        finally { Interlocked.Exchange(ref _busy, 0); }
    }

    /// <summary>Checks once per game process that the override layout is exactly the expected one.</summary>
    private bool Verify(out string? error)
    {
        error = null;
        if (_verified) return true;
        if (!_timeline.Resolve(out error)) return false;
        var module = _engine.ReadModuleBytesPublic();
        if (module.Length == 0) { error = "Could not read the game module."; return false; }

        int applier = -1, count = 0;
        foreach (var off in Pattern.FindAll(module, Pattern.Parse(SigApplier), 4)) { count++; if (applier < 0) applier = off; }
        if (count != 1)
        {
            error = "Weather: the game's weather-override code is not the expected one on this build — refusing (needs an update).";
            _engine.LogPublic($"{error} (applier matches: {count})");
            return false;
        }
        var window = new byte[Math.Min(0x600, module.Length - applier)];
        Buffer.BlockCopy(module, applier, window, 0, window.Length);
        foreach (var s in ApplierSnippets)
        {
            var found = false;
            foreach (var _ in Pattern.FindAll(window, Pattern.Parse(s), 1)) { found = true; break; }
            if (!found)
            {
                error = "Weather: override layout differs from the expected one on this build — refusing (needs an update).";
                _engine.LogPublic($"{error} (missing: {s})");
                return false;
            }
        }
        foreach (var s in ClampSnippets)
        {
            var found = false;
            foreach (var _ in Pattern.FindAll(module, Pattern.Parse(s), 1)) { found = true; break; }
            if (!found)
            {
                error = "Weather: clamp/expiry layout differs on this build — refusing (needs an update).";
                _engine.LogPublic($"{error} (missing: {s})");
                return false;
            }
        }
        _verified = true;
        _engine.LogPublic($"Weather: override layout verified at +0x{applier:X}");
        return true;
    }

    private void Copy(ulong wm, int from, int to) => _engine.WriteBytesPublic(wm + (ulong)to, _engine.ReadBytesPublic(wm + (ulong)from, 4));
    private float F(ulong a) { var b = _engine.ReadBytesPublic(a, 4); return b.Length == 4 ? BitConverter.ToSingle(b, 0) : float.NaN; }
    private static float Clamp01(float v) => float.IsNaN(v) ? 0f : Math.Clamp(v, 0f, 1f);
}
