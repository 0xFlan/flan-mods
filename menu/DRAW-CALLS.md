# RS Menu — base draw-call research and renderer map

Status: offline research note (2026-12-27). No console contact, no game
process and no runtime check. The RS Menu host mock (`rs_menu_mock.py`) is
our own code and does not use the engine.

Reference snapshot (read-only): `/tmp/leonida-pr8-read` (MIT loader tree,
(c) James St-Pierre). Paths below are relative to that tree unless marked.
Only method names, ordering and line references are recorded here. **No
upstream code, images, fonts or theme data were copied.**

Tags: **[V]** = read directly in the reference source at the cited line;
**[D]** = design decision from RetailStack design of record `30` §3.5 /
`docs/contracts/API.md`; **[U]** = unverified on GTA VI PPSA01547
01.003.001 / FW 14.42.

## 1. Hook entry points and context

| Fact | Citation | Tag |
| --- | --- | --- |
| The render hook entry `ol_core_render(holder)` guards re-entry and calls `renderMenu(holder)` | `base/core/src/core.cpp:460-472` | [V] |
| `ol_core_image(creator, args, url)` forwards to `createImage(...)` | `base/core/src/core.cpp:475-477` | [V] |
| Render entry is the render-context vtable `Acquire` slot; image entry is the `ImageCreator` vtable `LoadProtocolImage` slot (slot 2 of the vtable at `0xa73b680`; every `img://` image of a movie goes through it) | `base/docs/HOOKS.md:43-49` | [V] snapshot |
| 01.003.001 offset seed: `acquire_slot = 0xa626ec0`, `image_slot = 0xa73b690` | `base/offsets/01.003.001.json:132,134` | [V] seed only |
| The menu is drawn inside the story-mode HUD movie of GFx (Scaleform); there is no other renderer; without the HUD the menu does not open | `base/docs/RENDERING.md:1-5,21-31` | [V] snapshot |
| `renderMenu` selects the HUD movie with `selectHud`, sets the movie, prepares objects, copies the immutable `View`, loads images, hides the menu when closed or the game is paused, and otherwise calls `updateMenu(view)` | `base/core/src/render.cpp:815-840` | [V] |
| The game clears the GFx display list every frame, so the menu sets everything again on every render, not only on change | `base/core/src/render.cpp:822-823`, `base/docs/RENDERING.md:41` | [V] |

Offset seed warning [D]: every RVA/slot in `profiles/` must be generated
from our own 01.003.001 `eboot.bin` via `profilegen`; the values above are
comparison seeds only and are never runtime truth.

## 2. Object model and construction (base)

| Object | Base construction | Citation | Tag |
| --- | --- | --- | --- |
| Root + menu sprite | `getVariable(ctx,&v,"root")`; `invoke(...,"flash.display.Sprite",...)`; `addChild(menu_)` | `base/core/src/gfx.cpp:66-73`, `base/core/src/render.cpp:412-426`, `base/include/ol/gfx.hpp:94-95` | [V] |
| Shape | construct `flash.display.Shape`, `addChild`, open member `graphics` | `base/core/src/gfx.cpp:173-178` | [V] |
| Masked layer | construct `flash.display.Sprite`, `addChild`, mask shape, set `mask` | `base/core/src/gfx.cpp:260-266` | [V] |
| Gradient / tint | `Array` + `push`/`splice`, `flash.geom.Matrix` + `createGradientBox`, `flash.geom.ColorTransform` multipliers | `base/core/src/gfx.cpp:132-164` | [V] |
| TextShadow | `Array` + `flash.filters.DropShadowFilter(...)`; only for text fields | `base/core/src/gfx.cpp:270-275`, `base/docs/RENDERING.md:44` | [V] |
| TextField | construct `flash.text.TextField`; set `embedFonts`, `wordWrap`, `multiline`, `selectable`, `mouseEnabled`, `visible`; `addChild`; set `filters`; place with `x/y/width/height/htmlText/visible` | `base/core/src/gfx.cpp:277-301` | [V] |
| Image | construct `flash.display.Loader`, `addChild`, `flash.net.URLRequest`; set `url`; `loader.load(request)`; poll loader `width`; `unload`/`load`; place with `x/y/width/height/visible` | `base/core/src/gfx.cpp:312-362` | [V] |
| Button icon | construct `rockstar.input_icons.InputIconV2`; `initializePress(picture, controller, enabled, blinks, false)`; position/scale/visible | `base/core/src/gfx.cpp:369-389` | [V] |

Engine rules recorded by the base authors (**all [V] snapshot**, and
important for any RS host renderer):

- Engine calls report success as any non-zero byte, not exactly 1
  (`RENDERING.md:37`).
- Returned object variables are linked by address and must stay in place
  while the movie lives (no stack locals) (`RENDERING.md:38-40`).
- Objects are set again on every render (`RENDERING.md:41`).
- Resizing an empty `flash.display.Loader` before its `width > 0` blanks
  the whole menu (`RENDERING.md:42-43`, `gfx.cpp:351-362`).
- A filter works only on a text field; on other objects it fills the bounds
  black (`RENDERING.md:44`).
- `beginGradientFill` works with movie-made arrays and matrix
  (`RENDERING.md:45`, `gfx.cpp:211-219`).
- An icon's loader is reused with `unload` and `load` (`RENDERING.md:46`,
  `gfx.cpp:320-333`).

## 3. Drawing primitives used by the base menu

| Primitive | Calls on the engine | Citation | Tag |
| --- | --- | --- | --- |
| Filled rounded rectangle | `graphics.beginFill(color, alpha)`, `drawRoundRect(x,y,w,h,radius*2,radius*2)`, `endFill` | `base/core/src/gfx.cpp:195-203` | [V] |
| Ellipse | `beginFill`, `drawEllipse`, `endFill` | `base/core/src/gfx.cpp:205-209` | [V] |
| Gradient rectangle | `beginGradientFill("linear", colors, alphas, ratios, matrix)`, `drawRoundRect`, `endFill` | `base/core/src/gfx.cpp:211-219`, `base/core/src/render.cpp:614-617` | [V] |
| Polygon / arrow | `beginFill`, `moveTo`, several `lineTo`, `endFill` | `base/core/src/gfx.cpp:246-258` | [V] |
| Ring part | loop of `moveTo`/`lineTo`, `endFill` | `base/core/src/gfx.cpp:222-244` | [V] |
| Clear shape | `graphics.clear` | `base/include/ol/gfx.hpp:149` | [V] |
| Text line | set `x/y/width/height/htmlText/visible`; measure with engine member `textWidth` | `base/core/src/gfx.cpp:294-301`, `base/include/ol/gfx.hpp:215` | [V] |
| Image display | `Loader.load(URLRequest)` asynchronously; `Loader.x/y/width/height/visible`; `unload` to switch | `base/core/src/gfx.cpp:320-362` | [V] |
| Image content | Image hook answers `img://` URLs: header/footer (`img://0/1869375489`, `...490`), blurred scene (`img://0/1869375491`), map icons (`img://7862371198674901435/<texture>`), accent (`img://0/186937550`) | `base/docs/RENDERING.md:66-74`, `base/core/src/images.cpp:110-134` | [V] |
| Screen texture from pixels | `gfxCreateImage`, write RGBA pixels into the texture (RGB bytes + alpha 255), `gfx_texture_image` to wrap an existing texture (blur) | `base/core/src/images.cpp:57-99` | [V] |
| Button icons | `ButtonIcon.show(parent, picture, box)`; `initializePress` | `base/core/src/gfx.cpp:369-389` | [V] |

## 4. Base menu composition (how the primitives are used)

| Part | Composition | Citation |
| --- | --- | --- |
| Object build | Root, overlay texts, menu sprite, background, rows, preview card; hidden until opened | `base/core/src/render.cpp:411-436` |
| Panel background | 8 stacked rounded shadow layers with alpha, blur mask rounded rect, panel sheet rounded rect | `base/core/src/render.cpp:503-514`; `base/docs/RENDERING.md:93-100` |
| Title bar / selected row bars | Gradient-filled shape bars; top/bottom edge bars | `base/core/src/render.cpp:614-620, 620-634`; `base/docs/RENDERING.md:100-101` |
| Panel/rows update | `drawPanel`, `drawBars`, header/footer art, title texts, hints, explanation strip, preview card, scrollbar, rows, `menu_.setVisible(true)` | `base/core/src/render.cpp:722-760` |
| Row widgets | Submenu/choice arrows (`drawArrow`), switch outline+gradient (on)/flat fill (off), changed dot, slider track/fill, heading lines, scrollbar | `base/core/src/widget.cpp:30-58, 60-76, 78-90, 92-115, 117-131, 133-155` |
| Hints and help | Hint icons/text, width measured by engine `textWidth`, optional wrap-to-fit | `base/core/src/render.cpp:518-556`; caption strip `render.cpp:591-595` |
| Overlay | Text lines placed above the menu; unused lines hidden | `base/core/src/render.cpp:762-771` |
| Row icons | Map icon URL through `Image.show(url, texture)`, `poll()`, `place(box)` | `base/core/src/render.cpp:122-130` |
| Preview card | Game-native `drawTexture` list fix-up on render; texture slots (`textureRequest`/`textureLoaded`/`textureRelease`) | `base/docs/RENDERING.md:76-91` |
| Input/navigation reference | Open combo toggles the menu; other controls ignored in that frame; text/number/choice actions are documented in base nav comments; L1/R1 change category page | `base/core/include/core/nav.hpp:41-60`; `base/core/src/nav.cpp:347` |

## 5. Mapping: RS mock primitives to base and our planned host renderer

| RS mock primitive / part | Closest base primitive (citations above) | Planned RS host renderer (design `30` §3.5; [D], console [U]) |
| --- | --- | --- |
| `fill_rect` (panels, tabs, rows, bars) | `Shape.drawRound` with radius (gfx.cpp:195-203), gradient bars (render.cpp:614-620) | Filled rectangles/bars drawn as GFx shapes; rebuild each frame; no blur or animated effects in v0.2. |
| `outline_rect` (panels, selected row, tab focus) | Edge bars/wider rounded fill (widget.cpp:38-41; render.cpp:620-635) | Draw outline as thicker rounded rect or edge bars; selected-row highlight color comes from our own RS theme. |
| `line` (content separator) | `moveTo`/`lineTo`/`beginFill`/`endFill` (gfx.cpp:246-258), heading lines (widget.cpp:117-131) | Straight separator line via graphics API. |
| `text` (all labels, values, titles, badges) | `flash.text.TextField` with `htmlText` (gfx.cpp:277-301) and optional DropShadowFilter (gfx.cpp:270-275) | RS host text fields use the game's fonts through GFx; text content and positions come from the tick-built immutable view. `textWidth` measurement strategy is open (see §7). |
| `panel` (content/header/footer panels) | Shadow stack + sheet + mask (render.cpp:503-514) | Simple rounded panel sheet; preview card, blur and shadow stack are not part of the mock and are not promised for v0.2. |
| `icon` (6–10 px rect markers, toggle/choice arrows) | `Shape.drawArrow` (gfx.cpp:246-258, widget.cpp:30-58), `ButtonIcon` (gfx.cpp:369-389), Loader images via image hook (images.cpp:119-134) | Mock icons are original rectangles only. Console version may use geometry or button icons; loaded bitmap icons only through the image hook with a validated URL. |
| Tab bar / row list / footer | Title bars, row shapes, texts, hints, explanation strip (render.cpp:698-760, 518-556, 591-595; widget.cpp) | RS own layout: header, five tabs, content panel, footer help. All positions original; no base panel dimensions or theme copied. |
| Dim background | Sheet rounded rect with backdrop alpha 0.60 (render.cpp:23, 513-514) | Simple full-screen dim or solid panel background; no blur in v0.2. |
| Header phase/PAID badges | No direct base equivalent (base title bar has left/middle/right text, render.cpp:260-273) | RS-specific shapes + text, colored by Phase A/B and PAID applied flags. |

## 6. Planned RS host renderer rules

From the design of record (`30` §3.5, §2.4 row 8) and
`docs/contracts/API.md`:

1. **The render hook only draws.** It never calls natives, mod code, Luau
   or the pad hook. Mod ticks, events, timers and native calls run on the
   game script tick from the pad hook.
2. **No logging, allocation, locks or file I/O in the render hook** [D].
   The draw list is built from an immutable view copied from the tick.
   This is stricter than the base reference, which calls `log()` on some
   failure paths during render (`base/core/src/render.cpp:414,419,424,
   428,432`; `base/core/src/gfx.cpp:175,347`). The base pattern is not
   copied; avoiding logs/allocs on the render thread is an RS rule to
   implement and audit in the host, not something this mock proves.
3. **The image hook only answers RS images.** It resolves validated host
   image URLs (for example RS header/footer/icons); it does not call
   natives or touch game memory beyond what the host already owns.
4. **Rebuild every frame.** GFx clears its display list each frame
   (`render.cpp:822-823`); the host re-issues the draw list every render.
   The mock rebuilds its draw list on every `render_menu()` call for the
   same reason.
5. **Input is captured only while open.** The host combo is L1+R3
   (`API.md` ui section); while closed, game input is untouched. The mock
   models this with `passthrough=True` and no state change.
6. **RS Menu is our own code.** We do not fork the upstream menu or copy
   its layout, theme, images, fonts or page framework. A vendor fallback
   for rendering only (`vendor/olbase/menu/`) is allowed only after an M1
   gate failure and separate approval (`30` §3.5).
7. **Safe mode still draws the menu.** It shows the banner and logs/status;
   mods and overrides are shown off.

## 7. Open questions and unverified points

1. **Console HUD context [U].** The base finds the story-mode HUD by asset
   path and child count (`base/docs/RENDERING.md:21-31`). The equivalent
   for PPSA01547 01.003.001 is not verified. Without the HUD movie the
   menu cannot open in the base design (`RENDERING.md:3-5`).
2. **GFx API names and behavior on GTA VI [U].** Method names and class
   names above are from the base snapshot; the game's Scaleform build for
   01.003.001 is untested here. E2b/S5 gates must confirm before relying
   on any of them.
3. **Text measurement [U].** The base reads engine `textWidth` during
   render (`render.cpp:551-552`; `gfx.hpp:215`). RS wants no allocation or
   logging in render; whether `textWidth` reads are allowed as read-only
   engine calls or must be precomputed on the tick is an open host design
   question.
4. **Fonts and mixed case.** The mock uses its own uppercase-only 5x7
   bitmap font; the console host uses game fonts via GFx. Visual metrics
   at 960x540 mock size do not predict game stage scaling.
5. **Image load latency [U].** `flash.display.Loader` images arrive later
   and must not be resized before `width > 0` (`RENDERING.md:42-43`). The
   mock draws everything synchronously and cannot test async loading.
6. **Render budget and frame rate [U].** No performance measurement
   exists; the base notes per-frame rebuild cost, but RS numbers are
   unknown. The mock frame timing says nothing about console.
7. **Preview card / blur / texture native calls.** Base preview card uses
   native `drawTexture` plus `drawLists` fix-up on the render thread
   (`RENDERING.md:76-91`). Not part of the mock and not promised for RS
   v0.2; any use needs its own gate.
8. **UI callback contract (resolved after this mock).** This mock found
   that `docs/contracts/API.md` described UI callbacks while
   `sdk/include/rs_api.h` had no callback fields. The contract now states
   that the C `rs_ui_page`/`rs_ui_item` descriptors stay callback-free,
   with no user pointer and no C registration call. The Luau binding
   layer keeps optional `onChange(value)` closures for toggle, number and
   choice items and `onActivate()` closures for action items, keyed by
   page/item id in the mod's Luau state; see `docs/contracts/API.md` and
   `sdk/luau/rs.d.luau`. Submenu and info items have no callbacks.
   The mock records action results in its host state
   (`MenuState.last_action_result`, `action_log`) and applies
   toggle/number/choice changes to the host-owned item value. It has no
   Luau VM, so it still cannot test a mod callback path. Real callback
   delivery remains untested until the Luau bindings are built.
9. **Visual acceptance [U].** M1 acceptance on console is manual by the
   user (`30` §3.5). The mock PNG is a layout/navigation check only and
   is not proof of in-game visuals.

## 8. Source list

- `/tmp/leonida-pr8-read/base/core/src/{render,gfx,images,hud,core,nav,widget}.cpp`
- `/tmp/leonida-pr8-read/base/core/include/core/{view,host,nav}.hpp`
- `/tmp/leonida-pr8-read/base/include/ol/gfx.hpp`
- `/tmp/leonida-pr8-read/base/docs/{RENDERING,HOOKS}.md`
- `/tmp/leonida-pr8-read/base/offsets/01.003.001.json` (seed only)
- RetailStack design of record: `../../docs/xom-research-2026-12-26/audit-retail-stack-2026-12-27/debate/30-rebuttal-final-design.md` §3.5
- `../docs/contracts/API.md`, `../sdk/include/rs_api.h`, `../sdk/luau/rs.d.luau`
