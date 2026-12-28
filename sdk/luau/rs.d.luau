--!strict
-- SPDX-License-Identifier: MIT
--
-- RetailStack rs_api v1.0 — typed Luau declarations (host provided).
--
-- The host injects ONE read-only global table, `rs`, into each sandboxed
-- script state. There is NO raw memory, NO native lookup/call, NO file or OS
-- access, NO pointers and NO debug/FFI library. Mods never hard-code game
-- offsets or addresses; use the typed functions below.
--
-- Every action returns a Status string ("ok" or an error name). The C enum
-- maps as: 0 ok, -1 invalid, -2 no_memory, -3 unsupported, -4 not_found,
-- -5 denied, -6 abi, -7 budget, -8 state, -9 fault.
-- Phases: "A" = no readable/writable game .text; "B" = code access proven.
-- Capabilities in manifest.json gate whole groups (see docs/contracts/API.md).

export type Status =
    "ok"
    | "invalid"
    | "no_memory"
    | "unsupported"
    | "not_found"
    | "denied"
    | "abi"
    | "budget"
    | "state"
    | "fault"

export type Handle = number

export type Vec3 = {
    x: number,
    y: number,
    z: number,
}

export type EventName =
    "play_started"
    | "player_died"
    | "vehicle_entered"
    | "vehicle_exited"
    | "wanted_changed"
    | "menu_open"
    | "menu_close"

export type UiItemKind = "submenu" | "toggle" | "number" | "choice" | "action" | "info"

export type UiItemBase = {
    id: string,
    label: string,
    help: string?,
    valueKey: string?,
    choices: { string }?,
    min: number?,
    max: number?,
    step: number?,
    submenuId: string?,
}

-- Luau binding-layer callbacks. They are NOT fields in the C rs_ui_item
-- descriptor and never cross rs_api. The host binding layer stores the
-- closures by page/item id and passes callback-free descriptors to the
-- C host. onChange is valid on toggle/number/choice; onActivate is valid
-- on action. Wrong-kind or non-function callbacks return "invalid".
export type UiSubmenuItem = UiItemBase & { kind: "submenu" }
export type UiToggleItem = UiItemBase & {
    kind: "toggle",
    onChange: ((value: boolean) -> ())?,
}
export type UiNumberItem = UiItemBase & {
    kind: "number",
    onChange: ((value: number) -> ())?,
}
export type UiChoiceItem = UiItemBase & {
    kind: "choice",
    onChange: ((value: string) -> ())?,
}
export type UiActionItem = UiItemBase & {
    kind: "action",
    onActivate: (() -> ())?,
}
export type UiInfoItem = UiItemBase & { kind: "info" }

export type UiItem =
    UiSubmenuItem
    | UiToggleItem
    | UiNumberItem
    | UiChoiceItem
    | UiActionItem
    | UiInfoItem

export type UiPage = {
    id: string,
    title: string,
    items: { UiItem },
}

export type PackInfo = {
    id: string,
    name: string,
    version: string,
    active: boolean,
    mode: "overlay" | "patch" | "rebuild" | "new",
    overrideCount: number,
}

export type ConfigValue = boolean | number | string

export type Version = {
    major: number,
    minor: number,
}

declare rs: {
    version: Version,
    log: (level: "info" | "warn" | "error", message: string) -> (),
    build: () -> string,
    phase: () -> "A" | "B",
    isPaidApplied: () -> boolean,

    player: {
        heal: (amount: number) -> Status,
        setWanted: (level: number) -> Status,
        setInvincible: (enabled: boolean) -> Status,
        getPosition: () -> (Vec3?, Status),
    },

    vehicle: {
        repair: () -> Status,
        setGod: (enabled: boolean) -> Status,
        boost: () -> Status,
        remove: () -> Status,
        spawnStock: (modelHash: number) -> Status,
    },

    world: {
        setWeather: (weatherId: number) -> Status,
        setTime: (hour: number, minute: number) -> Status,
        freezeTime: (frozen: boolean) -> Status,
        notify: (text: string) -> Status,
    },

    movement: {
        teleportToWaypoint: () -> Status,
    },

    ui: {
        -- Optional onChange/onActivate closures on UiItem stay in the host
        -- binding layer; the C descriptor has no callback fields.
        registerPage: (page: UiPage) -> (Handle?, Status),
        openPage: (pageId: string) -> Status,
    },

    config: {
        get: (key: string, default: ConfigValue?) -> (ConfigValue?, Status),
        set: (key: string, value: ConfigValue) -> Status,
    },

    events: {
        on: (event: EventName, callback: (event: EventName) -> ()) -> (Handle?, Status),
        off: (subscription: Handle) -> Status,
    },

    timers: {
        after: (delayMs: number, callback: () -> ()) -> (Handle?, Status),
        every: (intervalMs: number, callback: () -> ()) -> (Handle?, Status),
        cancel: (timer: Handle) -> Status,
    },

    assets: {
        activePack: (packId: string) -> (boolean?, Status),
        packInfo: (packId: string) -> (PackInfo?, Status),
    },

    hooks: {
        -- Phase B only. Phase A returns (nil, "unsupported").
        subscribe: (catalogId: string, callback: (catalogId: string) -> ()) -> (Handle?, Status),
        unsubscribe: (subscription: Handle) -> Status,
    },
}
