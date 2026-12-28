/* RUNEGUN MOD Â· LOCAL CONSOLE
   A safe, allowlisted port of the v7.0 run-console workflow. Commands are
   registered through ModAPI; no input is evaluated as JavaScript. */
(function () {
  "use strict";

  const COLOR = "#c9b8ff";
  const VALID_RUN_STATES = ["play", "pause", "held", "rune", "choice", "wait"];

  (function (ModAPI) {
    if (window.__runegunConsoleInstalled) return;
    window.__runegunConsoleInstalled = true;

    const state = {
      open: false,
      pausedByConsole: false,
      history: [],
      historyIndex: -1,
      lines: [],
      maxLines: 120,
      box: null,
      input: null,
      output: null,
      targetIdx: null
    };
    const gatePaths = { coop: "console/coop", john: "console/john", nacho: "console/nacho", sigma: "console/sigma" };
    let gateOpen = false;
    const normalizeCode = value => String(value || "").trim().replace(/\s+/g, " ").toLowerCase();
    async function hashCode(value) {
      if (typeof crypto === "undefined" || !crypto.subtle || typeof TextEncoder === "undefined")
        throw new Error("SHA-256 is unavailable in this WebView; use a secure app/browser context.");
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(normalizeCode(value)));
      return Array.from(new Uint8Array(digest)).map(byte => byte.toString(16).padStart(2, "0")).join("");
    }
    async function readGateHash(path) {
      if (typeof Signal === "undefined" || typeof Signal.init !== "function" || !Signal.init() || !Signal.db)
        throw new Error("Firebase is not configured, so the shared-run gate cannot be read.");
      const read = Signal.db.ref(path).once("value");
      const timeout = new Promise((resolve, reject) => setTimeout(() => reject(new Error("Firebase gate read timed out.")), 8000));
      const snapshot = await Promise.race([read, timeout]);
      return String(snapshot.val() || "").trim().toLowerCase();
    }
    const addLine = (text) => {
      state.lines.push(String(text));
      if (state.lines.length > state.maxLines) state.lines.shift();
      render();
    };
    const playerForEdit = () => {
      if (typeof players === "undefined" || !players || !players.length)
        throw new Error("Start a run first; there is no active warden.");
      if (state.targetIdx !== null && players[state.targetIdx]) return players[state.targetIdx];
      const idx = typeof Net !== "undefined" && Net.active ? (Net.localIdx || 0) : 0;
      return players[idx] || players[0];
    };
    const requireRun = () => {
      if (typeof Game === "undefined" || !VALID_RUN_STATES.includes(Game.state))
        throw new Error("This command needs an active run.");
      return playerForEdit();
    };
    const requireEditAccess = () => {
      if (typeof Net === "undefined" || !Net.active) return;
      if (Net.role !== "host") throw new Error("Only the co-op host may edit a shared descent.");
      if (typeof ConsoleGate !== "undefined" ? !ConsoleGate.granted() : !gateOpen)
        throw new Error("Shared-run edits are sealed. Authenticate with the v7.0 console gate first.");
    };
    const afterEdit = () => {
      if (typeof Net !== "undefined" && Net.active && Net.role === "host" &&
          typeof Coop !== "undefined" && Coop.running && typeof Coop.resyncEdit === "function") {
        Coop.resyncEdit();
      }
    };
    const numberArg = (value, label, min, max) => {
      if (value === undefined || !/^\d+$/.test(value)) throw new Error("Usage: " + label);
      const number = Number(value);
      if (!Number.isSafeInteger(number) || number < min || number > max)
        throw new Error("Value must be from " + min + " to " + max + ".");
      return number;
    };
    /* The local console is a client-side tool that can change a run's state;
       it must not function during co-op (lobby or active shared descent). */
    const inCoop = () => {
      if (typeof Net !== "undefined" && Net && (Net.active || (Net.role && Net.role !== "none"))) return true;
      if (typeof Coop !== "undefined" && Coop && Coop.running) return true;
      if (typeof Game !== "undefined" && Game && Game.state === "lobby") return true;
      return false;
    };
    const enforceCoopLock = notify => {
      if (!inCoop()) return false;
      if (state.open || state.pausedByConsole) {
        state.open = false;
        state.pausedByConsole = false;
        if (state.box) state.box.classList.remove("on");
      }
      if (notify) {
        const msg = "LOCAL CONSOLE IS DISABLED DURING CO-OP";
        if (typeof toast === "function") { try { toast(msg); } catch (e) {} }
        else if (ModAPI && typeof ModAPI.log === "function") { try { ModAPI.log(msg, "warn"); } catch (e) {} }
      }
      return true;
    };
    const register = (name, callback, options) => ModAPI.registerCommand(name, function () {
      if (enforceCoopLock(true)) throw new Error("The local run console is disabled during co-op.");
      return callback.apply(this, arguments);
    }, options);

    register("auth", async args => {
      const sub = String(args[0] || "").toLowerCase();
      if (sub === "off") {
        gateOpen = false;
        if (typeof ConsoleGate !== "undefined") ConsoleGate.revoke();
        addLine("SHARED-RUN CONSOLE SEALED.");
        return;
      }
      if (sub === "hash") {
        const rest = args.slice(1);
        let target = rest.join(" ");
        let gate = "coop";
        if (rest.length > 1 && Object.prototype.hasOwnProperty.call(gatePaths, rest[rest.length - 1].toLowerCase()))
          gate = rest.pop().toLowerCase();
        target = rest.join(" ");
        if (!target) throw new Error("Usage: auth hash <code> [coop|john|nacho|sigma].");
        addLine("SHA-256 Â· " + await hashCode(target) + "\nStore this digest as a String at /" + gatePaths[gate] + " in Firebase. The code itself is not saved.");
        return;
      }
      const code = args.join(" ");
      if (!code) {
        addLine("AUTH Â· " + (gateOpen || (typeof ConsoleGate !== "undefined" && ConsoleGate.granted()) ? "OPEN" : "SEALED") +
          "\n  auth <code>       authenticate this session (co-op host only)\n  auth hash <code> [gate]   print SHA-256 for Firebase /console/<gate>\n  auth off          seal the console again");
        return;
      }
      if (typeof Net !== "undefined" && Net.active && Net.role !== "host")
        throw new Error("Only the co-op host may authenticate the shared-run console.");
      if (typeof ConsoleGate !== "undefined") {
        const result = await ConsoleGate.verifyAny(code);
        gateOpen = !!result.ok;
        if (!result.ok) throw new Error("That code did not open a configured console gate (" + result.reason + ").");
      } else {
        const digest = await hashCode(code);
        let matched = false;
        for (const [gate, path] of Object.entries(gatePaths)) {
          const stored = await readGateHash(path);
          if (!stored) continue;
          if (!/^[a-f0-9]{64}$/.test(stored)) throw new Error("Firebase /" + path + " is not a SHA-256 digest.");
          if (stored === digest) { matched = true; break; }
        }
        gateOpen = matched;
        if (!matched) throw new Error("That code did not open a configured console gate.");
      }
      addLine("SHARED-RUN CONSOLE OPEN FOR THIS SESSION Â· host edits are enabled.");
    }, { description: "Authenticate, inspect, or seal the shared-run console", usage: "auth <code>|hash <code>|off" });

    register("help", () => {
      const rows = ModAPI.listCommands().sort((a, b) => a.primary.localeCompare(b.primary));
      const width = Math.max(27, ...rows.map(item => item.usage.length)) + 2;
      addLine("LOCAL RUN CONSOLE Â· commands are allowlisted (no JavaScript evaluation)\n" +
        rows.map(item => "  " + item.usage.padEnd(width) + item.description).join("\n") +
        "\nOpen/close: F9, backtick, or the CONSOLE button.");
    }, { description: "Show the command reference", usage: "help" });

    register("status", () => {
      const p = typeof players !== "undefined" && players && players.length ? playerForEdit() : null;
      const playerName = p && typeof CHARS !== "undefined" && CHARS[p.char] ? CHARS[p.char].name : (p ? p.char : "none");
      addLine("STATE " + (Game && Game.state ? Game.state.toUpperCase() : "UNKNOWN") +
        " Â· WAVE " + (Game.wave || 0) + " Â· SOULS " + (Game.score || 0) +
        " Â· FLOOR " + ((Game.mapIdx || 0) + 1) + "\nWARDEN " + playerName +
        (p ? " Â· HP " + Math.ceil(p.hp) + "/" + p.maxHp + " Â· REROLLS " + (p.rerolls || 0) : ""));
    }, { description: "Show current run and warden status", usage: "status" });

    register("list", () => addLine(typeof RUNE_IDS !== "undefined"
      ? RUNE_IDS.map(id => RUNES[id].glyph + " " + id + " â€” " + RUNES[id].name).join("\n")
      : "Rune registry is unavailable."), { description: "List rune ids", usage: "list" });

    register("runes", () => {
      const p = playerForEdit();
      const held = Object.keys(p.runes || {}).filter(id => p.runes[id] > 0);
      addLine(held.length
        ? held.map(id => (RUNES[id] ? RUNES[id].glyph + " " : "") + id + " Ã—" + p.runes[id]).join("\n")
        : "No runes held.");
    }, { description: "List runes held by your warden", usage: "runes" });

    function editRune(action, args) {
      requireEditAccess();
      const p = requireRun();
      const id = String(args[0] || "").toLowerCase();
      if (!id || !Object.prototype.hasOwnProperty.call(RUNES, id))
        throw new Error("Unknown rune. Run list to see valid ids.");
      const current = p.runes[id] || 0;
      const amount = action === "set"
        ? numberArg(args[1], "set <rune> <0-99>", 0, 99)
        : numberArg(args[1] === undefined ? "1" : args[1], action + " <rune> [1-99]", 1, 99);
      const next = action === "add" ? current + amount : action === "remove" ? Math.max(0, current - amount) : amount;
      if (next > 99) throw new Error("Rune stacks cannot exceed 99.");
      if (next) p.runes[id] = next; else delete p.runes[id];
      if (Array.isArray(p.lockedRunes)) {
        p.lockedRunes = p.lockedRunes.filter(key => p.runes[key] > 0);
        if (!p.lockedRunes.length) p.lockedRunes = null;
      }
      recalc(p);
      if (typeof checkRuneLock === "function") checkRuneLock(p);
      if (typeof refreshRuneStrip === "function") refreshRuneStrip();
      afterEdit();
      addLine((RUNES[id].name || id) + " Ã—" + (p.runes[id] || 0) + " Â· stats recalculated");
    }
    ["add", "set", "remove"].forEach(action => register(action,
      args => editRune(action, args), {
        description: action === "add" ? "Add rune stacks" : action === "set" ? "Set rune stacks" : "Remove rune stacks",
        usage: action === "set" ? "set <rune> <0-99>" : action + " <rune> [count]"
      }));

    register("clear", () => {
      requireEditAccess();
      const p = requireRun();
      p.runes = {};
      p.lockedRunes = null;
      recalc(p);
      if (typeof refreshRuneStrip === "function") refreshRuneStrip();
      afterEdit();
      addLine("Runes cleared.");
    }, { description: "Clear your runes for this run", usage: "clear" });

    register("heal", () => {
      requireEditAccess();
      const p = requireRun();
      p.hp = p.maxHp;
      p.downed = false;
      if (typeof updateHp === "function") updateHp();
      afterEdit();
      addLine("Warden healed to full.");
    }, { description: "Restore your warden's vitality", usage: "heal" });

    register("souls", args => {
      requireEditAccess();
      requireRun();
      const amount = numberArg(args[0], "souls <1-1000000>", 1, 1000000);
      Game.score += amount;
      if (typeof updateScore === "function") updateScore();
      addLine("Added " + amount.toLocaleString() + " souls Â· run total " + Game.score.toLocaleString() + ".");
    }, { description: "Add souls to the current run only", usage: "souls <amount>" });

    register("floors", () => {
      let out = FLOORS.map((floor, index) => (index + 1) + ". " + floor.name).join("\n");
      const customs = (typeof ModAPI !== "undefined" && ModAPI && typeof ModAPI.listCustomFloors === "function")
        ? ModAPI.listCustomFloors() : [];
      if (customs.length) {
        const here = (typeof ModAPI.currentCustomFloor === "function") ? ModAPI.currentCustomFloor() : null;
        out += "\n\nCUSTOM FLOORS (side-floors — `tp <id|name>` to enter):\n" + customs.map((f, i) =>
          (i + 1) + ". " + f.name + " [" + f.id + "] — warden: " + (f.boss || "none") +
          (f.enemies === false ? " · ENEMY-LESS" : "") + " · kind " + f.kind +
          (here && here.id === f.id ? "  ← YOU ARE HERE" : "")
        ).join("\n");
      }
      addLine(out);
    }, { description: "List floors, including mod side-floors", usage: "floors" });

    register("tp", args => {
      requireEditAccess();
      requireRun();
      const input = args.join(" ").trim();
      if (!input) throw new Error("Usage: tp <floor number|name|saloon|unknown|rift>. Use floors to list floors.");
      const normalized = value => value.toLowerCase().replace(/^the\s+/, "").replace(/[^a-z0-9]+/g, " ").trim();

      /* sub-floors are their own stages, entered through their scene hooks */
      const key = normalized(input);
      if (key === "saloon" || key === "singular" || key === "unknown" || key === "rift" || key === "hush") {
        if (typeof Net !== "undefined" && Net.active)
          throw new Error("Sub-floor teleports are solo only.");
        /* hand the stage over cleanly: clear every other stage's flag first */
        Game.inSaloon = false; Game.inUnknown = false; Game.inRift = false;
        Game.riftCreature = null; Game.riftPicks = null;
        if (typeof rift !== "undefined") rift = null;
        if (key === "saloon" || key === "singular") {
          if (typeof enterSaloon !== "function") throw new Error("The saloon is not loaded in this build.");
          enterSaloon();
          addLine("Teleported to THE SINGULAR.");
        } else if (key === "unknown") {
          if (typeof enterUnknown !== "function") throw new Error("THE UNKNOWN is not loaded in this build.");
          enterUnknown();
          addLine("Teleported to THE UNKNOWN.");
        } else {
          if (typeof setupRiftStage !== "function") throw new Error("The rift is not loaded in this build.");
          setupRiftStage();
          addLine("Teleported to the RIFT.");
        }
        return;
      }

      /* mod side-floors match by qualified/bare id first, then by name */
      const customs = (typeof ModAPI !== "undefined" && ModAPI && typeof ModAPI.listCustomFloors === "function")
        ? ModAPI.listCustomFloors() : [];
      const wantedId = input.trim().toLowerCase();
      const byId = customs.find(f => f.id === wantedId || f.rawId === wantedId);
      if (byId) {
        if (typeof Net !== "undefined" && Net.active)
          throw new Error("Custom floors are solo only (no co-op floor sync yet).");
        if (typeof ModAPI.enterCustomFloor !== "function" || !ModAPI.enterCustomFloor(byId.id))
          throw new Error("Could not enter custom floor " + byId.id + ".");
        if (Game.state !== "play" && Game.state !== "pause") setState("play");
        addLine("Teleported to custom floor: " + byId.name + " [" + byId.id + "]" +
          (byId.boss ? "." : " (enemy-less — the way down stands open)."));
        return;
      }

      let idx = -1;
      if (/^\d+$/.test(input)) idx = Number(input) - 1;
      else {
        const wanted = normalized(input);
        const matches = FLOORS.map((floor, index) => ({ index, name: normalized(floor.name) }))
          .filter(floor => floor.name === wanted || floor.name.includes(wanted));
        if (matches.length > 1) throw new Error("Floor name is ambiguous; use a longer name.");
        if (matches.length) idx = matches[0].index;
        if (idx < 0) {
          const cm = customs.filter(f => normalized(f.name) === wanted || normalized(f.name).includes(wanted));
          if (cm.length > 1) throw new Error("Custom floor name is ambiguous; use its id (see `floors`).");
          if (cm.length) {
            if (typeof Net !== "undefined" && Net.active)
              throw new Error("Custom floors are solo only (no co-op floor sync yet).");
            if (!ModAPI.enterCustomFloor(cm[0].id))
              throw new Error("Could not enter custom floor " + cm[0].id + ".");
            if (Game.state !== "play" && Game.state !== "pause") setState("play");
            addLine("Teleported to custom floor: " + cm[0].name + " [" + cm[0].id + "].");
            return;
          }
        }
      }
      if (idx < 0 || idx >= FLOORS.length) throw new Error("No matching floor. Use floors to list valid destinations.");
      Game.inRift = false;
      Game.riftCreature = null;
      Game.riftPicks = null;
      Game.inSaloon = false;
      Game.inUnknown = false;
      Game.modFloorId = null;   // a loop teleport leaves any side-floor behind
      Game.mapIdx = idx;
      setupFloor(false);
      Game.intermission = 2.5;
      if (Game.state !== "play" && Game.state !== "pause") setState("play");
      if (typeof Net !== "undefined" && Net.active && Net.role === "host" && Coop.running) Coop.sendFloor();
      addLine("Teleported to floor " + (idx + 1) + ": " + FLOORS[idx].name + ".");
    }, { description: "Jump to a loop floor, a mod side-floor (by id or name), or a sub-floor (saloon, unknown, rift)", usage: "tp <number|name|custom-floor id|saloon|unknown|rift>", aliases: ["teleport"] });

    register("enemies", () => addLine(Object.keys(ETYPES).join("\n")),
      { description: "List enemy ids", usage: "enemies" });

    function wakeBoss() {
      requireEditAccess();
      requireRun();
      const cfWake = (typeof ModAPI !== "undefined" && ModAPI && typeof ModAPI.currentCustomFloor === "function")
        ? ModAPI.currentCustomFloor() : null;
      if (cfWake && !cfWake.boss) throw new Error("This custom floor has no warden to wake (enemy-less floor).");
      if (Game.inSaloon || Game.inUnknown || Game.inRift) throw new Error("A floor warden cannot be spawned in this stage.");
      if (Game.boss && !Game.boss.dead) throw new Error("A warden is already active.");
      Game.chestsOpened = Game.chestsTotal;
      SEAL.state = "ready";
      if (typeof updateSeals === "function") updateSeals();
      spawnBoss();
      addLine("Current floor warden summoned.");
    }
    const orbAliases = ["orb", "runeorb", "rune-orb", "rune", "runespawn"];
    function spawnRuneOrbsLocal(n) {
      const p = requireRun();
      if (typeof genThreeRunes !== "function") throw new Error("The rune pool is unavailable in this build.");
      for (let i = 0; i < n; i++) {
        const angle = n > 1 ? i / n * Math.PI * 2 : Math.random() * Math.PI * 2;
        const radius = 90 + (i % 3) * 30;
        const x = Math.max(40, Math.min(MAP.w - 40, p.x + Math.cos(angle) * radius));
        const y = Math.max(40, Math.min(MAP.h - 40, p.y + Math.sin(angle) * radius));
        const orb = { x, y, r: 20, ids: genThreeRunes(p), t: 0 };
        pickups.push(typeof assignId === "function" ? assignId(orb) : orb);
      }
    }

    register("spawn", args => {
      requireEditAccess();
      const p = requireRun();
      const type = String(args[0] || "").toLowerCase();
      if (type === "boss" || type === "warden") { wakeBoss(); return; }
      if (orbAliases.includes(type)) {
        const n = args[1] === undefined ? 1 : numberArg(args[1], "spawn orb [1-20]", 1, 20);
        spawnRuneOrbsLocal(n);
        addLine("Dropped " + n + " rune orb" + (n === 1 ? "" : "s") + " near your warden.");
        return;
      }
      const count = args[1] === undefined ? 1 : numberArg(args[1], "spawn <enemy> [1-20]", 1, 20);
      if (!type || !Object.prototype.hasOwnProperty.call(ETYPES, type))
        throw new Error("Unknown enemy id. Use enemies to list valid ids.");
      if (enemies.length + count > 350) throw new Error("Enemy limit reached; clear some enemies first.");
      for (let i = 0; i < count; i++) {
        const angle = i / count * Math.PI * 2 + (Math.random() - 0.5) * 0.24;
        const radius = 180 + (i % 3) * 36;
        const x = Math.max(60, Math.min(MAP.w - 60, p.x + Math.cos(angle) * radius));
        const y = Math.max(60, Math.min(MAP.h - 60, p.y + Math.sin(angle) * radius));
        enemies.push(spawnEnemy(type, x, y));
      }
      addLine("Spawned " + count + " " + type + (count === 1 ? "" : "s") + " near your warden.");
    }, { description: "Spawn enemies, a rune orb, or the floor warden (max 20)", usage: "spawn <enemy|orb|boss> [count]" });

    register("boss", () => wakeBoss(), { description: "Wake the current floor's warden", usage: "boss", aliases: ["warden", "spawnboss"] });

    register("orb", args => {
      requireEditAccess();
      requireRun();
      const n = args[0] === "spawn"
        ? (args[1] === undefined ? 1 : numberArg(args[1], "orb [1-20]", 1, 20))
        : (args[0] === undefined ? 1 : numberArg(args[0], "orb [1-20]", 1, 20));
      spawnRuneOrbsLocal(n);
      addLine("Dropped " + n + " rune orb" + (n === 1 ? "" : "s") + " near your warden.");
    }, { description: "Drop rune orbs nearby", usage: "orb [count]", aliases: orbAliases.slice(1) });

    register("vault", args => {
      const raw = args[0];
      if (raw === undefined) {
        addLine("VAULT BANK Â· " + (Meta.bank || 0).toLocaleString() + " souls");
        return;
      }
      requireEditAccess();
      const match = /^([+-]?)(\d+)$/.exec(raw);
      if (!match) throw new Error("Usage: vault [amount] Â· vault +N adds Â· vault -N takes away Â· vault N sets.");
      const value = Number(match[2]);
      if (!Number.isSafeInteger(value) || value > 100000000) throw new Error("Amount must be from 0 to 100,000,000.");
      const before = Meta.bank || 0;
      Meta.bank = match[1] === "+" ? before + value : match[1] === "-" ? Math.max(0, before - value) : value;
      if (typeof metaSave === "function") metaSave();
      if (typeof refreshMenu === "function") refreshMenu();
      addLine("VAULT BANK Â· " + before.toLocaleString() + " â†’ " + Meta.bank.toLocaleString() + " souls.");
    }, { description: "View or edit the saved vault bank", usage: "vault [amount|+N|-N]", aliases: ["bank"] });

    function vaultCatalogLocal() {
      const out = [];
      for (const id of Object.keys(CHARS)) out.push({ key: "char:" + id, name: CHARS[id].name, group: "WARDENS", max: null });
      for (const id of Object.keys(SKINS)) out.push({ key: "skin:" + id, name: SKINS[id].name, group: "WARPAINT", max: null });
      for (const [petId, pet] of Object.entries(PTYPES)) {
        out.push({ key: "pet:" + petId, name: pet.name, group: "PETS", max: null });
        for (const [upgradeId, upgrade] of Object.entries(pet.upgrades || {}))
          out.push({ key: "petbuff:" + petId + ":" + upgradeId, name: upgrade.name, group: "PET UPGRADES", max: upgrade.once ? 1 : (upgrade.max || 1) });
      }
      out.push({ key: "buff:rerolls", name: "EXTRA RE-ROLLS", group: "BLESSINGS", max: 10 });
      out.push({ key: "npc:keeper", name: "THE KEEPER", group: "THE SALOON", max: null });
      return out;
    }
    register("unlock", args => {
      const target = String(args[0] || "").toLowerCase();
      if (!target) throw new Error("Usage: unlock <key|all|list|hard|chaos>. Try unlock list.");
      requireEditAccess();
      const catalog = vaultCatalogLocal();

      if (target === "list") {
        const groups = [];
        for (const item of catalog) {
          let g = groups.find(x => x.name === item.group);
          if (!g) groups.push(g = { name: item.group, items: [] });
          g.items.push(item.key + (item.max ? " (max Ã—" + item.max + ")" : ""));
        }
        addLine("UNLOCK KEYS â€” bare ids also work when unambiguous\n" +
          groups.map(g => g.name + "\n  " + g.items.join("\n  ")).join("\n") +
          "\nDESCENTS\n  hard Â· chaos   (unlock all opens both, along with the full glossary)");
        return;
      }
      if (target === "hard" || target === "chaos") {
        const key = target === "hard" ? "boss:4" : "boss:" + UNK_KIND;
        if (Meta.slain[key]) {
          addLine((target === "hard" ? "HARD" : "CHAOS") + " DESCENT is already unlocked.");
          return;
        }
        Meta.slain[key] = true;
        persistUnlocks();
        addLine((target === "hard" ? "HARD" : "CHAOS") + " DESCENT UNLOCKED.");
        return;
      }
      if (target === "all") {
        let changed = 0;
        const unlock = (key, value) => {
          const current = Meta.unlocked[key];
          const alreadyUnlocked = value === true ? !!current : (Number(current) || 0) >= value;
          if (alreadyUnlocked) return;
          Meta.unlocked[key] = value;
          changed++;
        };
        for (const item of catalog) unlock(item.key, item.max ? item.max : true);

        const opened = [];
        for (const [key, name] of [["boss:4", "HARD"], ["boss:" + UNK_KIND, "CHAOS"]]) {
          if (!Meta.slain[key]) { Meta.slain[key] = true; opened.push(name); }
        }
        let lore = 0;
        for (const entry of BESTIARY) {
          if (!Meta.slain[entry.key]) { Meta.slain[entry.key] = true; lore++; }
        }
        for (const id of RUNE_IDS) {
          if (!Meta.runesSeen[id]) { Meta.runesSeen[id] = true; lore++; }
        }
        persistUnlocks();
        addLine((changed
          ? "UNLOCKED " + changed + " VAULT " + (changed === 1 ? "ENTRY" : "ENTRIES") + "."
          : "THE VAULT IS ALREADY FULLY UNLOCKED.") +
          (opened.length ? " DESCENTS OPEN: " + opened.join(" Â· ") + "." : "") +
          (lore ? " GLOSSARY COMPLETE: " + lore + " RECORDS FILLED." : ""));
        return;
      }

      /* a specific entry, by full key or an unambiguous bare id */
      let item = catalog.find(x => x.key === target);
      if (!item) {
        const matches = catalog.filter(x => x.key.slice(x.key.lastIndexOf(":") + 1) === target);
        if (matches.length > 1) throw new Error("'" + target + "' is ambiguous â€” " + matches.map(m => m.key).join(" Â· "));
        item = matches[0];
      }
      if (!item) throw new Error("No vault entry named '" + target + "'. Try unlock list.");
      Meta.unlocked[item.key] = item.max ? item.max : true;
      persistUnlocks();
      addLine(item.group + " Â· " + item.name + " UNLOCKED" + (item.max ? " (Ã—" + item.max + ")" : "") + ".");
    }, { description: "Unlock a vault entry, every entry, a descent, or list keys", usage: "unlock <key|all|list|hard|chaos>" });

    function persistUnlocks() {
      if (typeof Game !== "undefined" && Game.devRun && typeof Dev !== "undefined" && Dev.snap) {
        try {
          Dev.snap = JSON.stringify(Meta);
          localStorage.setItem(SAVE_KEY, Dev.snap);
        } catch (e) {}
      } else if (typeof metaSave === "function") {
        metaSave();
      }
      if (typeof refreshMenu === "function") refreshMenu();
      if (typeof Game !== "undefined" && Game.state === "vault" && typeof renderVault === "function") renderVault();
    }

    /* --- target selection (co-op) and its p1..pN shortcuts --- */
    function setTarget(value) {
      const raw = String(value || "").trim().toLowerCase();
      if (!raw || raw === "off" || raw === "local" || raw === "reset" || raw === "0") {
        state.targetIdx = null;
        addLine("TARGET Â· local warden.");
        return;
      }
      let idx = -1;
      if (/^p?\d+$/.test(raw)) idx = Number(raw.replace(/^p/, "")) - 1;
      else {
        idx = players.findIndex(pl => {
          const name = CHARS[pl.char] ? CHARS[pl.char].name.toLowerCase() : "";
          return name.includes(raw) || String(pl.char).toLowerCase() === raw;
        });
      }
      if (idx < 0 || idx >= players.length) throw new Error("No such warden. Use target 1..N, p1..pN, or target off.");
      state.targetIdx = idx;
      addLine("TARGET Â· P" + (idx + 1) + " " +
        (CHARS[players[idx].char] ? CHARS[players[idx].char].name : players[idx].char) + ".");
    }
    register("target", args => setTarget(args.join(" ")),
      { description: "Choose which warden run-edit commands touch (co-op)", usage: "target <1..N|name|off>" });
    for (let i = 1; i <= 9; i++) {
      register("p" + i, () => setTarget(String(i)),
        { description: "Target warden P" + i, usage: "p" + i });
    }

    /* --- warden loadout edits --- */
    register("char", args => {
      requireEditAccess();
      const p = requireRun();
      const id = String(args[0] || "").toLowerCase();
      if (!id) throw new Error("Usage: char <id>.");
      if (typeof CHARS === "undefined" || !Object.prototype.hasOwnProperty.call(CHARS, id))
        throw new Error("Unknown character id: " + id + ".");
      if (CHARS[id].consoleOnly && !Meta.unlocked["char:" + id])
        throw new Error("That warden is sealed. Authenticate first.");
      p.char = id;
      p.dashCdBase = CHARS[id].dashCd;
      p.dashDur = CHARS[id].dashDur || 0.18;
      p.dashSpeed = CHARS[id].dashSpeed || 720;
      recalc(p);
      afterEdit();
      addLine("Warden is now " + CHARS[id].name + ".");
    }, { description: "Change the current warden's character", usage: "char <id>" });

    function equipPetLocal(p, type) {
      p.pet = type;
      if (typeof pets !== "undefined" && typeof spawnPet === "function" && typeof assignId === "function") {
        pets.length = 0;
        for (const pl of players) if (pl.pet && PTYPES[pl.pet]) pets.push(assignId(spawnPet(pl.pet, pl)));
      }
    }
    register("pet", args => {
      requireEditAccess();
      const p = requireRun();
      const what = String(args.join(" ") || "").trim().toLowerCase();
      if (!what || what === "list") {
        const lines = Object.keys(PTYPES).map(k => "  " + k + " Â· " + PTYPES[k].name + (p.pet === k ? "  â†" : ""));
        addLine("PETS Â· bound: " + (p.pet && PTYPES[p.pet] ? PTYPES[p.pet].name : "none") +
          "\n" + lines.join("\n") + "\nUse pet <id> or pet none.");
        return;
      }
      if (what !== "none" && !Object.prototype.hasOwnProperty.call(PTYPES, what))
        throw new Error("Unknown familiar '" + what + "'. Run pet with no argument to list them.");
      const type = what === "none" ? null : what;
      equipPetLocal(p, type);
      afterEdit();
      addLine(type ? PTYPES[type].name + " BOUND" : "FAMILIAR RELEASED");
    }, { description: "Bind or release a familiar", usage: "pet <id|none|list>" });

    register("skin", args => {
      requireEditAccess();
      const p = requireRun();
      const what = String(args[0] || "").toLowerCase();
      if (!what || what === "list") {
        const lines = Object.keys(SKINS).map(k => "  " + k + " Â· " + SKINS[k].name + (p.skin === k ? "  â†" : ""));
        addLine("WARPAINT Â· wearing: " + (SKINS[p.skin] ? SKINS[p.skin].name : p.skin) +
          "\n" + lines.join("\n") + "\nUse skin <id>.");
        return;
      }
      if (!Object.prototype.hasOwnProperty.call(SKINS, what))
        throw new Error("Unknown warpaint '" + what + "'. Run skin with no argument to list it.");
      p.skin = what;
      afterEdit();
      addLine("Wearing " + SKINS[what].name + ".");
    }, { description: "Set the warden's warpaint", usage: "skin <id|list>" });

    register("gunskin", args => {
      requireEditAccess();
      const p = requireRun();
      const what = String(args[0] || "").toLowerCase();
      if (!what || what === "list") {
        const lines = Object.keys(SKINS).map(k => "  " + k + " Â· " + SKINS[k].name + (p.gunSkin === k ? "  â†" : ""));
        addLine("GUN PAINT Â· wearing: " + (p.gunSkin && SKINS[p.gunSkin] ? SKINS[p.gunSkin].name : GUN_STOCK.name) +
          "\n  none Â· " + GUN_STOCK.name + (p.gunSkin ? "" : "  â†") +
          "\n" + lines.join("\n") + "\nUse gunskin <id> or gunskin none.");
        return;
      }
      if (what !== "none" && what !== "stock" && !Object.prototype.hasOwnProperty.call(SKINS, what))
        throw new Error("Unknown gun paint '" + what + "'. Run gunskin with no argument to list it.");
      p.gunSkin = what === "none" || what === "stock" ? null : what;
      afterEdit();
      addLine(p.gunSkin ? "Gun painted " + SKINS[p.gunSkin].name : "Gun paint stripped");
    }, { description: "Set or strip the gun paint", usage: "gunskin <id|none|list>" });

    register("rerolls", args => {
      requireEditAccess();
      const p = requireRun();
      if (args[0] === undefined) {
        addLine("Â· " + p.rerolls + " re-roll" + (p.rerolls === 1 ? "" : "s") + " left.");
        return;
      }
      const n = numberArg(args[0], "rerolls <0-99>", 0, 99);
      p.rerolls = n;
      if (typeof updateRerolls === "function") updateRerolls();
      afterEdit();
      addLine("Re-rolls set to " + n + ".");
    }, { description: "View or set re-rolls", usage: "rerolls [count]" });

    register("bonusruneslots", args => {
      requireEditAccess();
      const p = requireRun();
      const n = numberArg(args[0], "bonusruneslots <0-9>", 0, 9);
      p.bonusRuneSlots = n;
      if (typeof checkRuneLock === "function") checkRuneLock(p);
      afterEdit();
      addLine("Bonus rune slots set to " + n + " (slots now " +
        (typeof runeSlotCount === "function" ? runeSlotCount(p) : n) + ").");
    }, { description: "Set extra rune slots", usage: "bonusruneslots <0-9>", aliases: ["bonus-rune-slots"] });

    /* --- THE UNKNOWN's attack runes --- */
    register("unknown", () => {
      if (typeof UNK_RUNES === "undefined") throw new Error("THE UNKNOWN's runes are not in this build.");
      const ids = Object.keys(UNK_RUNES).sort((a, b) =>
        (UNK_RUNES[a].phase || 0) - (UNK_RUNES[b].phase || 0) || a.localeCompare(b));
      addLine(ids.map(id => (RUNES[id] ? RUNES[id].glyph + " " : "") + id +
        " Â· PHASE " + (UNK_RUNES[id].phase || 0) + " Â· " + (UNK_RUNES[id].name || id)).join("\n"));
    }, { description: "List THE UNKNOWN's attack runes", usage: "unknown", aliases: ["unkrunes"] });

    register("cast", args => {
      requireEditAccess();
      requireRun();
      const id = String(args[0] || "").toLowerCase();
      const U = Game.unk;
      if (typeof UNK_RUNES === "undefined" || !id || !Object.prototype.hasOwnProperty.call(UNK_RUNES, id))
        throw new Error("Unknown attack rune. Use unknown to list them.");
      if (!Game.inUnknown || !U || U.stage !== "fight")
        throw new Error("cast is available only while THE UNKNOWN is in its fight stage.");
      if (typeof unkStartGroup !== "function") throw new Error("THE UNKNOWN is not loaded in this build.");
      for (const c of (U.casts || [])) if (c.h) c.h.busy = false;
      U.casts = []; U.left = 0;
      unkStartGroup([id]);
      addLine("Forced THE UNKNOWN to cast " + id + " (" + (UNK_RUNES[id].name || id) + ").");
    }, { description: "Force THE UNKNOWN's next attack", usage: "cast <rune>" });

    /* --- secret unlock code --- */
    register("cheat", () => {
      requireEditAccess();
      const on = !Meta.cheatSecret;
      Meta.cheatSecret = on;
      Meta.showHiddenRunes = on;
      if (on) {
        if (CHARS.shredder) Meta.unlocked["char:shredder"] = true;
        for (const k in PTYPES) Meta.unlocked["pet:" + k] = true;
      }
      persistUnlocks();
      addLine(on
        ? "SECRET CODE ACTIVE Â· SHREDDER and every pet unlocked."
        : "SECRET CODE SEALED.");
    }, { description: "Toggle the secret unlock code", usage: "cheat" });

    /* --- clipboard --- */
    register("copy", async args => {
      let payload = args.join(" ").trim();
      if (!payload) {
        for (let i = state.lines.length - 1; i >= 0; i--) {
          const m = /SHA-256 Â· ([a-f0-9]{64})/.exec(state.lines[i]);
          if (m) { payload = m[1]; break; }
        }
        if (!payload) payload = state.lines[state.lines.length - 1] || "";
      }
      if (!payload) throw new Error("Nothing to copy.");
      let ok = false;
      try { if (navigator.clipboard && navigator.clipboard.writeText) { await navigator.clipboard.writeText(payload); ok = true; } } catch (e) {}
      if (!ok) {
        try {
          const ta = document.createElement("textarea");
          ta.value = payload; document.body.appendChild(ta); ta.select();
          ok = document.execCommand("copy"); ta.remove();
        } catch (e) {}
      }
      addLine(ok ? "Copied to the clipboard: " + (payload.length > 70 ? payload.slice(0, 70) + "â€¦" : payload)
                 : "Clipboard is unavailable in this WebView.");
    }, { description: "Copy the last digest or given text", usage: "copy [text]" });

    /* --- session log --- */
    function showEvents() {
      const recent = state.lines.slice(-30);
      addLine("SESSION LOG (" + state.lines.length + " lines):\n" + recent.join("\n"));
    }
    register("events", showEvents, { description: "Show recent console output", usage: "events" });
    register("log", showEvents, { description: "Show recent console output", usage: "log" });

    /* --- features the base build does not ship --- */
    register("devtools", () => addLine("TEST TOOLS are not available in this build."),
      { description: "(unavailable) toggle test tools", usage: "devtools [on|off]", aliases: ["testtools"] });
    register("pvp", () => addLine("PVP is not available in this build."),
      { description: "(unavailable) PvP mode", usage: "pvp", aliases: ["versus"] });

    register("console", () => toggle(), { description: "Toggle the console overlay", usage: "console" });

    function render() {
      if (!state.output) return;
      state.output.textContent = state.lines.join("\n");
      state.output.scrollTop = state.output.scrollHeight;
    }
    function toggle(force) {
      const wantOpen = force === undefined ? !state.open : !!force;
      if (enforceCoopLock(wantOpen)) return;
      state.open = wantOpen;
      if (!state.box) return;
      state.box.classList.toggle("on", state.open);
      if (state.open) {
        if (typeof Game !== "undefined" && Game.state === "play" && !(typeof Net !== "undefined" && Net.active)) {
          state.pausedByConsole = true;
          if (typeof setState === "function") setState("pause");
        }
        render();
        try { state.input.focus({ preventScroll: true }); } catch (e) { state.input.focus(); }
      } else {
        if (state.pausedByConsole && Game.state === "pause" && typeof setState === "function") setState("play");
        state.pausedByConsole = false;
      }
    }

    function init() {
      const style = document.createElement("style");
      style.id = "runegun-console-style";
      style.textContent = `
        #runegunConsole{position:fixed;inset:8% 5%;z-index:120;display:none;flex-direction:column;max-width:920px;max-height:84vh;margin:auto;padding:12px;background:rgba(8,7,17,.97);border:1px solid ${COLOR};box-shadow:0 0 32px rgba(157,107,255,.28);color:#e8e2d0;font:12px "Courier New",monospace;letter-spacing:.04em;pointer-events:auto;user-select:text;-webkit-user-select:text;box-sizing:border-box;padding-bottom:max(12px,env(safe-area-inset-bottom));touch-action:manipulation}
        #runegunConsole.on{display:flex}#runegunConsole .rg-head{display:flex;align-items:center;justify-content:space-between;gap:8px;padding-bottom:8px;border-bottom:1px solid #2c2a45;color:${COLOR}}
        #runegunConsole .rg-actions{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}#runegunConsole button{padding:5px 9px;border:1px solid #45415f;background:#171426;color:#e8e2d0;font:10px "Courier New",monospace;letter-spacing:.1em;cursor:pointer}
        #runegunConsole .rg-output{flex:1;min-height:0;overflow:auto;padding:8px 2px;white-space:pre-wrap;overflow-wrap:anywhere;color:#c8c4d6;line-height:1.5}
        #runegunConsole .rg-input{display:flex;flex:0 0 auto;gap:8px;align-items:center;border-top:1px solid #2c2a45;padding-top:8px;color:#7dff5e}#runegunConsole input{flex:1;min-width:0;padding:8px;background:#100e1b;border:1px solid #45415f;color:#e8e2d0;font:12px "Courier New",monospace;user-select:text;-webkit-user-select:text}
        #runegunConsole .rg-help{padding-top:6px;color:#8a86a0;font-size:9px}#runegunConsoleToggle{position:fixed;left:max(12px,env(safe-area-inset-left));bottom:max(12px,env(safe-area-inset-bottom));z-index:119;padding:7px 10px;background:rgba(8,7,17,.92);border:1px solid ${COLOR};color:${COLOR};font:10px "Courier New",monospace;letter-spacing:.12em;cursor:pointer}
        @media(max-width:600px){#runegunConsole{inset:auto 10px auto;top:calc(var(--rg-console-vv-top,0px) + max(8px,env(safe-area-inset-top)));height:calc(var(--rg-console-vv-height,100dvh) - 16px - env(safe-area-inset-top) - env(safe-area-inset-bottom));max-height:none;padding:8px}#runegunConsole .rg-head{align-items:center;flex-direction:row;padding-bottom:6px}#runegunConsole .rg-actions{gap:4px}#runegunConsole button{padding:7px 8px}#runegunConsole .rg-input{padding-top:6px}#runegunConsole input{font-size:16px}#runegunConsole .rg-help{display:none}}
      `;
      document.head.appendChild(style);
      const box = document.createElement("section");
      box.id = "runegunConsole";
      box.setAttribute("aria-label", "Runegun local run console");
      box.innerHTML = `<div class="rg-head"><strong>LOCAL RUN CONSOLE Â· F9 / BACKTICK</strong><span class="rg-actions"><button type="button" data-action="clear">CLEAR</button><button type="button" data-action="close">CLOSE</button></span></div><div class="rg-output" role="log" aria-live="polite"></div><form class="rg-input"><span>&gt;</span><input autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Console command"></form><div class="rg-help">Type help for commands Â· shared-run edits require the v7.0 console gate Â· arbitrary JavaScript is never evaluated</div>`;
      document.body.appendChild(box);
      const button = document.createElement("button");
      button.id = "runegunConsoleToggle";
      button.type = "button";
      button.textContent = "CONSOLE";
      button.setAttribute("aria-label", "Open local run console");
      document.body.appendChild(button);
      state.box = box;
      state.input = box.querySelector("input");
      state.output = box.querySelector(".rg-output");
      const syncVisualViewport = () => {
        const viewport = window.visualViewport;
        box.style.setProperty("--rg-console-vv-height", (viewport ? viewport.height : window.innerHeight) + "px");
        box.style.setProperty("--rg-console-vv-top", (viewport ? viewport.offsetTop : 0) + "px");
      };
      syncVisualViewport();
      window.addEventListener("resize", syncVisualViewport);
      if (window.visualViewport) {
        window.visualViewport.addEventListener("resize", syncVisualViewport);
        window.visualViewport.addEventListener("scroll", syncVisualViewport);
      }
      box.querySelector('[data-action="close"]').addEventListener("click", () => toggle(false));
      box.querySelector('[data-action="clear"]').addEventListener("click", () => { state.lines = []; render(); });
      button.addEventListener("click", () => toggle());
      box.querySelector("form").addEventListener("submit", async event => {
        event.preventDefault();
        if (enforceCoopLock(true)) { state.input.value = ""; return; }
        const line = state.input.value.trim();
        state.input.value = "";
        state.historyIndex = -1;
        if (!line) return;
        const shown = /^auth\s+hash(?:\s|$)/i.test(line) ? "auth hash <code>" :
          /^auth\s+off$/i.test(line) ? "auth off" :
          /^auth(?:\s|$)/i.test(line) ? "auth <code>" : line;
        if (!/^auth\s+\S+/i.test(line) || /^auth\s+off$/i.test(line)) state.history.push(shown);
        addLine("> " + shown);
        try {
          const result = await ModAPI.executeCommand(line, { source: "local-console" });
          if (result !== undefined) addLine(result);
        } catch (error) {
          addLine("ERROR: " + (error && error.message ? error.message : String(error)));
        }
        state.input.focus();
      });
      state.input.addEventListener("keydown", event => {
        event.stopPropagation();
        if (event.key === "ArrowUp") {
          event.preventDefault();
          if (state.historyIndex < state.history.length - 1) state.historyIndex++;
          state.input.value = state.history[state.history.length - 1 - state.historyIndex] || "";
        } else if (event.key === "ArrowDown") {
          event.preventDefault();
          state.historyIndex = Math.max(-1, state.historyIndex - 1);
          state.input.value = state.historyIndex < 0 ? "" : (state.history[state.history.length - 1 - state.historyIndex] || "");
        } else if (event.key === "Escape") {
          event.preventDefault();
          toggle(false);
        }
      });
      window.addEventListener("keydown", event => {
        if (event.key !== "F9" && event.code !== "Backquote") return;
        if (event.target && /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName) && event.target !== state.input) return;
        event.preventDefault();
        if (enforceCoopLock(true)) return;
        toggle();
      });
      addLine("Ready. Type help for the v7.0 run-console command set.");
    }

    /* Close the overlay the moment a co-op lobby/descent begins; it stays
       sealed until co-op ends. */
    try {
      if (ModAPI && typeof ModAPI.registerEvent === "function") ModAPI.registerEvent("coop:start");
      if (ModAPI && typeof ModAPI.on === "function") {
        ModAPI.on("coop:start", () => { enforceCoopLock(false); });
      }
    } catch (e) {}
    window.RG_RunConsole = { open: () => toggle(true), close: () => toggle(false), toggle, log: addLine };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
    else init();
  })(window.ModAPI);
})();
