using System;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FH6Mod.Cheats.RuntimeHook;
using FH6Mod.Cheats.Season;
using FH6Mod.Cheats.Sql;
using FH6Mod.Services;
using Material.Icons;
using Microsoft.Extensions.DependencyInjection;

namespace FH6Mod.ViewModels.Pages;

public partial class UnlocksViewModel : PageViewModelBase
{
    private readonly CheatService _cheats;
    private readonly GameProcessService _game;
    private readonly LogService _log;

    public override string PageTitle => "Unlocks";
    public override string PageSubtitle => "All cheats in one place.";
    public override MaterialIconKind PageIcon => MaterialIconKind.LockOpenVariantOutline;

    [ObservableProperty] private string? _statusMessage;
    [ObservableProperty] private bool _statusIsError;
    [ObservableProperty] private string? _logText;
    [ObservableProperty] private bool _canToggle;

    // --- Profile values ---
    [ObservableProperty] private bool _isCreditsOn;
    [ObservableProperty] private string _creditsAmountText = "999999999";

    [ObservableProperty] private bool _isWheelspinsOn;
    [ObservableProperty] private string _wheelspinsAmountText = "999";

    [ObservableProperty] private bool _isSuperWheelspinsOn;
    [ObservableProperty] private string _superWheelspinsAmountText = "999";

    [ObservableProperty] private bool _isSkillPointsOn;
    [ObservableProperty] private string _skillPointsAmountText = "999999";

    [ObservableProperty] private bool _isSellPayoutOn;
    [ObservableProperty] private string _sellPayoutText = "5";

    // --- Drift & Skills ---
    [ObservableProperty] private bool _isDriftMultiOn;
    [ObservableProperty] private string _driftMultiText = "10";
    [ObservableProperty] private bool _isNoSkillBreakOn;
    [ObservableProperty] private bool _isFreezeAIOn;

    // --- Time of Day ---
    [ObservableProperty] private bool _isTimeOfDayOn;
    [ObservableProperty] private string _timeOfDayText = "12.0";

    // --- Mission Timer ---
    [ObservableProperty] private bool _isMissionTimerOn;
    [ObservableProperty] private string _missionTimerText = "0";

    // --- Season ---
    [ObservableProperty] private int _selectedSeason;
    [ObservableProperty] private string _currentSeasonText = "Unknown";
    [ObservableProperty] private bool _seasonAvailable;

    // --- Weather ---
    [ObservableProperty] private string _currentWeatherText = "Press Read to capture.";
    [ObservableProperty] private string _rainText = "0.00";
    [ObservableProperty] private string _wetnessText = "0.00";
    [ObservableProperty] private string _atmosphereText = "0.00";
    [ObservableProperty] private string _windText = "0.00";

    // --- XP ---
    [ObservableProperty] private string _xpAmountText = "100000";

    // --- Instant Rewards ---
    [ObservableProperty] private string _grantAmountText = "100";
    [ObservableProperty] private string _currentRewardsText = "Current counts appear after first use.";

    public UnlocksViewModel()
        : this(App.Services.GetRequiredService<CheatService>(),
               App.Services.GetRequiredService<GameProcessService>(),
               App.Services.GetRequiredService<LogService>()) { }

    public UnlocksViewModel(CheatService cheats, GameProcessService game, LogService log)
    {
        _cheats = cheats;
        _game = game;
        _log = log;
        _game.StatusChanged += OnGameStatusChanged;
        _log.Changed += OnLogChanged;
        CanToggle = _game.IsAttached;
        if (CanToggle) RefreshSeason(queryGame: false);
    }

    private void OnGameStatusChanged()
    {
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            CanToggle = _game.IsAttached;
            if (!CanToggle)
            {
                StatusMessage = "FH6 is not running — start the game first.";
                SeasonAvailable = false;
                CurrentSeasonText = "Unknown";
                CurrentRewardsText = "Current counts appear after first use.";
            }
            else
            {
                RefreshSeason(queryGame: false);
                RefreshRewards();
            }
        });
    }

    private void OnLogChanged()
    {
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            LogText = _log.GetTail(60);
        });
    }

    private static int Parse(string s, int fallback)
        => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : fallback;

    /// <summary>
    /// Parses a float and returns its IEEE bit pattern as int (the hook caves store raw
    /// float bits). <paramref name="allowZero"/> lets 0 through — needed for "freeze the
    /// mission timer" (0x) and "midnight" (0.0 h); multipliers keep rejecting 0.
    /// </summary>
    private static int ParseFloatAsIntBits(string s, float fallback, bool allowZero = false, float max = float.MaxValue)
    {
        if (!float.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var f)
            || float.IsNaN(f) || f < 0 || (!allowZero && f == 0) || f > max)
            f = fallback;
        return BitConverter.ToInt32(BitConverter.GetBytes(f), 0);
    }

    private void Toggle(RuntimeProfileFeature f, bool target, int value, string nameLabel)
    {
        var ok = _cheats.Apply(f, value, target);
        SetStatus(ok, ok
            ? (target ? $"{nameLabel} ON." : $"{nameLabel} OFF.")
            : _cheats.LastError);
    }

    /// <summary>
    /// Pushes a new value into a running hook. If the hook is not enabled yet, enabling it
    /// with that value is what the user meant — "Set" / preset buttons used to fail with
    /// "X is not enabled" until the toggle was flipped first, which read as "doesn't work".
    /// </summary>
    private void ApplyValue(RuntimeProfileFeature f, int value, string nameLabel)
    {
        bool ok;
        if (_cheats.IsActive(f))
        {
            ok = _cheats.UpdateValue(f, value);
            SetStatus(ok, ok ? $"{nameLabel} updated." : _cheats.LastError);
        }
        else
        {
            ok = _cheats.Apply(f, value, true);
            SetStatus(ok, ok ? $"{nameLabel} ON." : _cheats.LastError);
        }
        RefreshToggleStates();
    }

    /// <summary>Mirror the engine's active-hook set into the toggle switches.</summary>
    private void RefreshToggleStates()
    {
        IsCreditsOn = _cheats.IsActive(RuntimeProfileFeature.Credits);
        IsWheelspinsOn = _cheats.IsActive(RuntimeProfileFeature.Wheelspins);
        IsSuperWheelspinsOn = _cheats.IsActive(RuntimeProfileFeature.SuperWheelspins);
        IsSkillPointsOn = _cheats.IsActive(RuntimeProfileFeature.SkillPoints);
        IsSellPayoutOn = _cheats.IsActive(RuntimeProfileFeature.SellFactor);
        IsDriftMultiOn = _cheats.IsActive(RuntimeProfileFeature.DriftScoreMultiplier);
        IsNoSkillBreakOn = _cheats.IsActive(RuntimeProfileFeature.NoSkillBreak);
        IsFreezeAIOn = _cheats.IsActive(RuntimeProfileFeature.FreezeAI);
        IsTimeOfDayOn = _cheats.IsActive(RuntimeProfileFeature.TimeOfDay);
        IsMissionTimerOn = _cheats.IsActive(RuntimeProfileFeature.MissionTimerTick);
    }

    private void SetStatus(bool ok, string? msg)
    {
        StatusIsError = !ok;
        StatusMessage = msg;
        Avalonia.Threading.Dispatcher.UIThread.Post(async () =>
        {
            await System.Threading.Tasks.Task.Delay(5000);
            StatusMessage = null;
        });
    }

    [RelayCommand] private void ClearLog() => _log.Clear();

    // ===== Quick Start =====
    [RelayCommand]
    private void QuickStart()
    {
        var cr = 999_999_999;
        var ok1 = _cheats.Apply(RuntimeProfileFeature.Credits, cr, true);
        IsCreditsOn = _cheats.IsActive(RuntimeProfileFeature.Credits);
        var ok2 = _cheats.RunSql(SqlFeature.FreeCarPrices);
        var ok3 = _cheats.RunSql(SqlFeature.AutoshowUnlock);
        var ok4 = _cheats.RunSql(SqlFeature.InstallFlags);
        var ok5 = _cheats.RunSql(SqlFeature.AddAllCars);

        var allOk = ok1 && ok2 && ok3 && ok4 && ok5;
        StatusIsError = !allOk;
        StatusMessage = allOk
            ? "Quick Start done — 999M credits, all cars free & unlocked."
            : "Partially applied. Check Database tab.";
    }

    // ===== Max All =====
    [RelayCommand]
    private void MaxAll()
    {
        var cr = 999_999_999;
        var ws = 999;
        var sws = 999;
        var sp = 999_999;

        CreditsAmountText = cr.ToString();
        WheelspinsAmountText = ws.ToString();
        SuperWheelspinsAmountText = sws.ToString();
        SkillPointsAmountText = sp.ToString();

        var ok1 = _cheats.Apply(RuntimeProfileFeature.Credits, cr, true);
        IsCreditsOn = _cheats.IsActive(RuntimeProfileFeature.Credits);
        var ok2 = _cheats.Apply(RuntimeProfileFeature.Wheelspins, ws, true);
        IsWheelspinsOn = _cheats.IsActive(RuntimeProfileFeature.Wheelspins);
        var ok3 = _cheats.Apply(RuntimeProfileFeature.SuperWheelspins, sws, true);
        IsSuperWheelspinsOn = _cheats.IsActive(RuntimeProfileFeature.SuperWheelspins);
        var ok4 = _cheats.Apply(RuntimeProfileFeature.SkillPoints, sp, true);
        IsSkillPointsOn = _cheats.IsActive(RuntimeProfileFeature.SkillPoints);

        var allOk = ok1 && ok2 && ok3 && ok4;
        SetStatus(allOk, allOk
            ? "Max All applied — all profile values maxed."
            : _cheats.LastError);
    }

    // ===== Credits =====
    [RelayCommand] private void ToggleCredits()
    {
        var on = !_cheats.IsActive(RuntimeProfileFeature.Credits);
        Toggle(RuntimeProfileFeature.Credits, on, Parse(CreditsAmountText, 1_000_000), "Credits");
        IsCreditsOn = _cheats.IsActive(RuntimeProfileFeature.Credits);
    }
    [RelayCommand] private void ApplyCredits()
        => ApplyValue(RuntimeProfileFeature.Credits, Parse(CreditsAmountText, 1_000_000), "Credits");
    [RelayCommand] private void SetCredits(string? amount) { if (amount is not null) { CreditsAmountText = amount; if (IsCreditsOn) ApplyCredits(); } }

    // ===== Wheelspins =====
    [RelayCommand] private void ToggleWheelspins()
    {
        var on = !_cheats.IsActive(RuntimeProfileFeature.Wheelspins);
        Toggle(RuntimeProfileFeature.Wheelspins, on, Parse(WheelspinsAmountText, 100), "Wheelspins");
        IsWheelspinsOn = _cheats.IsActive(RuntimeProfileFeature.Wheelspins);
    }
    [RelayCommand] private void ApplyWheelspins()
        => ApplyValue(RuntimeProfileFeature.Wheelspins, Parse(WheelspinsAmountText, 100), "Wheelspins");
    [RelayCommand] private void SetWheelspins(string? a) { if (a is not null) { WheelspinsAmountText = a; if (IsWheelspinsOn) ApplyWheelspins(); } }

    // ===== Super Wheelspins =====
    [RelayCommand] private void ToggleSuperWheelspins()
    {
        var on = !_cheats.IsActive(RuntimeProfileFeature.SuperWheelspins);
        Toggle(RuntimeProfileFeature.SuperWheelspins, on, Parse(SuperWheelspinsAmountText, 100), "Super Wheelspins");
        IsSuperWheelspinsOn = _cheats.IsActive(RuntimeProfileFeature.SuperWheelspins);
    }
    [RelayCommand] private void ApplySuperWheelspins()
        => ApplyValue(RuntimeProfileFeature.SuperWheelspins, Parse(SuperWheelspinsAmountText, 100), "Super Wheelspins");
    [RelayCommand] private void SetSuperWheelspins(string? a) { if (a is not null) { SuperWheelspinsAmountText = a; if (IsSuperWheelspinsOn) ApplySuperWheelspins(); } }

    // ===== Skill Points =====
    [RelayCommand] private void ToggleSkillPoints()
    {
        var on = !_cheats.IsActive(RuntimeProfileFeature.SkillPoints);
        Toggle(RuntimeProfileFeature.SkillPoints, on, Parse(SkillPointsAmountText, 10_000), "Skill Points");
        IsSkillPointsOn = _cheats.IsActive(RuntimeProfileFeature.SkillPoints);
    }
    [RelayCommand] private void ApplySkillPoints()
        => ApplyValue(RuntimeProfileFeature.SkillPoints, Parse(SkillPointsAmountText, 10_000), "Skill Points");
    [RelayCommand] private void SetSkillPoints(string? a) { if (a is not null) { SkillPointsAmountText = a; if (IsSkillPointsOn) ApplySkillPoints(); } }

    // ===== Sell Payout =====
    [RelayCommand] private void ToggleSellPayout()
    {
        var on = !_cheats.IsActive(RuntimeProfileFeature.SellFactor);
        Toggle(RuntimeProfileFeature.SellFactor, on, Parse(SellPayoutText, 5), "Sell Payout x");
        IsSellPayoutOn = _cheats.IsActive(RuntimeProfileFeature.SellFactor);
    }
    [RelayCommand] private void ApplySellPayout()
        => ApplyValue(RuntimeProfileFeature.SellFactor, Parse(SellPayoutText, 5), "Sell Payout x");

    // ===== Drift Score Multiplier =====
    [RelayCommand] private void ToggleDriftMulti()
    {
        var on = !_cheats.IsActive(RuntimeProfileFeature.DriftScoreMultiplier);
        Toggle(RuntimeProfileFeature.DriftScoreMultiplier, on, ParseFloatAsIntBits(DriftMultiText, 10f), "Drift Score x");
        IsDriftMultiOn = _cheats.IsActive(RuntimeProfileFeature.DriftScoreMultiplier);
    }
    [RelayCommand] private void ApplyDriftMulti()
        => ApplyValue(RuntimeProfileFeature.DriftScoreMultiplier, ParseFloatAsIntBits(DriftMultiText, 10f), "Drift Score x");

    // ===== No Skill Break =====
    [RelayCommand] private void ToggleNoSkillBreak()
    {
        var on = !_cheats.IsActive(RuntimeProfileFeature.NoSkillBreak);
        Toggle(RuntimeProfileFeature.NoSkillBreak, on, 0, "No Skill Break");
        IsNoSkillBreakOn = _cheats.IsActive(RuntimeProfileFeature.NoSkillBreak);
    }

    // ===== Freeze AI =====
    [RelayCommand] private void ToggleFreezeAI()
    {
        var on = !_cheats.IsActive(RuntimeProfileFeature.FreezeAI);
        Toggle(RuntimeProfileFeature.FreezeAI, on, 0, "Freeze AI");
        IsFreezeAIOn = _cheats.IsActive(RuntimeProfileFeature.FreezeAI);
    }

    // ===== Time of Day =====
    // The UI takes hours (0.0-24.0; 0 = midnight is valid). The game's clock field is
    // seconds of day, so the hook receives hours * 3600 as float bits.
    private int TimeOfDayBits
    {
        get
        {
            if (!float.TryParse(TimeOfDayText, NumberStyles.Float, CultureInfo.InvariantCulture, out var h)
                || float.IsNaN(h) || h < 0f || h > 24f)
                h = 12f;
            var seconds = (h >= 24f ? 0f : h) * 3600f;
            return BitConverter.ToInt32(BitConverter.GetBytes(seconds), 0);
        }
    }

    [RelayCommand] private void ToggleTimeOfDay()
    {
        var on = !_cheats.IsActive(RuntimeProfileFeature.TimeOfDay);
        Toggle(RuntimeProfileFeature.TimeOfDay, on, TimeOfDayBits, "Time of Day");
        IsTimeOfDayOn = _cheats.IsActive(RuntimeProfileFeature.TimeOfDay);
    }
    [RelayCommand] private void ApplyTimeOfDay()
        => ApplyValue(RuntimeProfileFeature.TimeOfDay, TimeOfDayBits, "Time of Day");
    // Presets apply immediately (and switch the hook on) — pressing "12" means "make it noon now".
    [RelayCommand] private void SetTimeOfDay(string? a) { if (a is not null) { TimeOfDayText = a; ApplyTimeOfDay(); } }

    // ===== Mission Timer =====
    // Scale is 0.0 (frozen) .. 10x; 0 is the headline use-case, so allowZero.
    private int MissionTimerBits => ParseFloatAsIntBits(MissionTimerText, 0f, allowZero: true, max: 10f);

    [RelayCommand] private void ToggleMissionTimer()
    {
        var on = !_cheats.IsActive(RuntimeProfileFeature.MissionTimerTick);
        Toggle(RuntimeProfileFeature.MissionTimerTick, on, MissionTimerBits, "Mission Timer");
        IsMissionTimerOn = _cheats.IsActive(RuntimeProfileFeature.MissionTimerTick);
    }
    [RelayCommand] private void ApplyMissionTimer()
        => ApplyValue(RuntimeProfileFeature.MissionTimerTick, MissionTimerBits, "Mission Timer");
    // The preset buttons used to bind to ApplyMissionTimerCommand with a CommandParameter the
    // parameterless command silently ignored — "0 (freeze)" never changed the value.
    [RelayCommand] private void SetMissionTimer(string? a) { if (a is not null) { MissionTimerText = a; ApplyMissionTimer(); } }

    // ===== Season =====
    [RelayCommand]
    private void SetSeasonToSpring() { SetSeasonValue(0, "Spring"); }
    [RelayCommand]
    private void SetSeasonToSummer() { SetSeasonValue(1, "Summer"); }
    [RelayCommand]
    private void SetSeasonToAutumn() { SetSeasonValue(2, "Autumn"); }
    [RelayCommand]
    private void SetSeasonToWinter() { SetSeasonValue(3, "Winter"); }

    [RelayCommand]
    private void RevertSeason()
    {
        var ok = _cheats.RevertSeason(out var err);
        SetStatus(ok, ok ? "Season back to the game's schedule." : err);
        RefreshSeason(queryGame: true);
    }

    // Two-way bound to the "Hold" switch: keep the chosen season across fast travel / reloads.
    [ObservableProperty] private bool _seasonHold;
    partial void OnSeasonHoldChanged(bool value) => _cheats.SeasonHold = value;

    private void SetSeasonValue(int season, string label)
    {
        var ok = _cheats.SetSeason(season, out var err);
        SetStatus(ok, ok ? $"Season set to {label}. Weather and lighting switch now; fast-travel if the scenery still shows the old season." : err);
        RefreshSeason(queryGame: true);
    }

    /// <summary>
    /// Updates the season line. <paramref name="queryGame"/> briefly hooks the game to ask
    /// its season manager; without it (automatic refreshes on attach) nothing is touched.
    /// </summary>
    private void RefreshSeason(bool queryGame)
    {
        var st = _cheats.GetSeasonStatus(queryGame);
        if (st is null)
        {
            CurrentSeasonText = queryGame ? "Not loaded (load into the world, then press Refresh)" : "Unknown — press Refresh";
            SeasonAvailable = false;
            return;
        }
        SeasonAvailable = st.Ready;
        CurrentSeasonText = st.Forced
            ? $"{SeasonChanger.SeasonName(st.EffectiveSeason)} (forced — schedule says {SeasonChanger.SeasonName(st.NaturalSeason)})"
            : st.Ready ? $"{SeasonChanger.SeasonName(st.NaturalSeason)} (natural)"
                       : "Not loaded (schedule missing — load into the world)";
    }

    [RelayCommand]
    private void RefreshSeasonStatus()
    {
        if (!_game.IsAttached) { CurrentSeasonText = "Not loaded"; SeasonAvailable = false; return; }
        RefreshSeason(queryGame: true);
        if (!SeasonAvailable) SetStatus(false, _cheats.LastError ?? "Season manager not available yet — drive in free roam, then press Refresh.");
    }

    // ===== Weather =====
    private static float ParseF(string s, float fallback)
        => float.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var f) ? f : fallback;

    [RelayCommand]
    private void ReadWeather()
    {
        if (!CanToggle) { SetStatus(false, "FH6 is not running."); return; }
        var s = _cheats.ReadWeather();
        if (s is null)
        {
            CurrentWeatherText = "Weather system not available yet — drive in free roam, then press Read again.";
            SetStatus(false, _cheats.LastError ?? "Weather system not available yet.");
            return;
        }
        CurrentWeatherText = $"Rain {s.Rain:0.00} · Wetness {s.Wetness:0.00} · Clouds {s.Atmosphere:0.00} · Wind {s.Wind:0.00} · Storm {s.Storm:0.00}"
                             + (s.Held ? "  (held by trainer)" : "  (game forecast)");
        RainText = s.Rain.ToString("0.00", CultureInfo.InvariantCulture);
        WetnessText = s.Wetness.ToString("0.00", CultureInfo.InvariantCulture);
        AtmosphereText = s.Atmosphere.ToString("0.00", CultureInfo.InvariantCulture);
        WindText = s.Wind.ToString("0.00", CultureInfo.InvariantCulture);
        SetStatus(true, "Weather state read.");
    }

    [RelayCommand]
    private void ApplyWeather()
    {
        if (!CanToggle) { SetStatus(false, "FH6 is not running."); return; }
        var ok = _cheats.SetWeather(
            ParseF(RainText, 0f), ParseF(WetnessText, 0f),
            ParseF(AtmosphereText, 0f), ParseF(WindText, 0f), out var err);
        SetStatus(ok, ok ? "Weather held. Press Natural to give it back to the game." : err);
        if (ok) ReadWeather();
    }

    /// <summary>Preset buttons: fill the four fields and apply. Parameter "rain,wetness,clouds,wind".</summary>
    [RelayCommand]
    private void WeatherPreset(string? values)
    {
        if (values is null) return;
        var p = values.Split(',');
        if (p.Length != 4) return;
        RainText = p[0]; WetnessText = p[1]; AtmosphereText = p[2]; WindText = p[3];
        ApplyWeather();
    }

    [RelayCommand]
    private void ReleaseWeather()
    {
        if (!CanToggle) { SetStatus(false, "FH6 is not running."); return; }
        var ok = _cheats.ReleaseWeather(out var err);
        SetStatus(ok, ok ? "Weather back to the game's forecast." : err);
        if (ok) ReadWeather();
    }

    // ===== XP grant =====
    [RelayCommand]
    private void GrantXp()
    {
        if (!CanToggle) { SetStatus(false, "FH6 is not running."); return; }
        if (!uint.TryParse(XpAmountText, out var amount) || amount == 0)
        {
            SetStatus(false, "Enter a valid XP amount.");
            return;
        }
        var ok = _cheats.GrantXp(amount, out var err);
        SetStatus(ok, ok ? $"Granted {amount} XP — level-ups and notifications follow the game's own path." : err);
    }

    // ===== Instant reward grants (call the game's grant function — no scanning) =====
    [RelayCommand]
    private void GrantWheelspins()
    {
        var v = Parse(GrantAmountText, 100);
        var ok = _cheats.GrantWheelspins(v);
        SetStatus(ok, ok ? $"Granted {v} wheelspins." : _cheats.LastError);
        RefreshRewards();
    }

    [RelayCommand]
    private void GrantSuperWheelspins()
    {
        var v = Parse(GrantAmountText, 100);
        var ok = _cheats.GrantSuperWheelspins(v);
        SetStatus(ok, ok ? $"Granted {v} super wheelspins." : _cheats.LastError);
        RefreshRewards();
    }

    private void RefreshRewards()
    {
        var r = _cheats.GetCurrentRewards();
        CurrentRewardsText = r is null
            ? "Current counts appear after first use."
            : $"Current: {r.Value.Wheelspins} wheelspins · {r.Value.SuperWheelspins} super";
    }
}
