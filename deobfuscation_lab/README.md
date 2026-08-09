# Luraph v14.7 Deobfuscation Lab – Полный аудит

Этот каталог содержит **полный набор инструментов** для проверки стойкости Luraph v14.7, собранных по вашему запросу: бесплатные деобфускаторы GitHub 2025-2026, YouTube-методы, и собственные разработки для дампа VM.

## Что проверялось

### 1. GitHub репозитории (2025-2026)

| Репозиторий | Версия | Статус | Результат на v14.7 |
|---|---|---|---|
| **PhoenixZeng/LuraphDeobfuscator** (Java) | v11.5-11.8.1 | Устарел, 2020-2023 | ❌ Полностью не работает на v14.7, ищет SoA `e[Q]` которого нет |
| **vfxecho/obfuscated-lua** | v14.4.2 | Анализ 39% opcode, Python | ⚠️ Статический анализ работает, но `luraph_deobfuscator.py` дает только SoA маппинг, не умеет buffer API и base85-range декодер. На наших семплах показал security_score 100 |
| **mehCake/luraph-deobfuscator-py** | v14.0.2 - 14.4.3 initv4 | Самый продвинутый, 180 коммитов, 2025 активный, Discord discord.gg/ScqDg85hsP | ⚠️ Требует `--script-key`, без ключа даже `--force` дает только 20-262 констант из тысяч, VM lifter скипается. На v14.7 определяет версию как `luraph_v14_4_initv4` (неверно), декодит 0 байт blob'ов |
| **wgwjifeng/luraph-deobfuscator** | claim all versions | Фейк: README только Discord https://discord.gg/b9GAkfkRbH и YouTube превью https://www.youtube.com/watch?v=I0oTM7TuUdM | ❌ Видео удалено по запросу CorruptedMemes LLC (владельцы Luraph). Сам репо содержит только `print(DiscordLink)` |
| **ShufflePerson/De4Lua** | universal | NodeJS, TS | ❌ Сам автор пишет: "De4Lua does NOT support virtualization. De-virtualization is planned" |
| **xgladius/luraphStringDeobfusactor** | strings | outdated | ❌ Только строки, не VM |
| **terrorlua/obfuscator-samples** | samples | Коллекция семплов 14.7 | ✅ Использовали для теста, 2 разных режима VM внутри v14.7 |

### 2. YouTube

- Запрос `luraph deobfuscator youtube 2026` – единственное релевантное видео `I0oTM7TuUdM` от Obscura Services – **удалено по копирайту**. Сохраненный скрин: "Video unavailable – removed following a copyright removal request by CorruptedMemes LLC"
- Остальные видео – фейки, ведут в Discord платные сервисы ($50-300 за декрипт).

Вывод: **публичных бесплатных YouTube-туториалов по v14.7 нет**, только приватные Discord-сервисы (Obscura, FXAP, MoonSec).

### 3. Web деобфускаторы

- `blink.new/p/luraph-deobfuscat-web-ion61ktj` – AI сгенерированный сайт, без реального бэкенда, просто принимает файл и не отдает результат.
- `lua-decompiler.ferib.dev` – не поддерживает Luraph VM.

## Архитектура Luraph v14.7 – почему так сложно

На основе двух семплов из `terrorlua/obfuscator-samples` (получили через `gh api git/blobs`):

### Вариант A (sample_big_1.lua, 1.2 МБ) – LPH initv4 + range encoder + buffer

```
return(function()local n,v,G,X,F,d,h,f,L,j,b,V,R,S=string.char,unpack,assert,tostring,pcall,5,loadstring,...
b=function(P)P=L(P,d);P=R(P,"z","!!!!!");return R(P,".....",S({},{__index=function(d,L)local R,P,K,N,g=f(L,1,5);local H=(g-33)+(N-33)*85...;R=V("<I4",H);...end}));
local d,L=b([==[LPH:V]7Sp]...]),b([==[LPH%-GNR]7m8...])
b=type;local V={... powers of two ...};local R=function(P) -- range decoder (LZMA-like)
  ...
  local n=R(d); d=R(L); d=buffer.fromstring(d); L,R=F(h,n,"Luraph   ",nil); return R(d)
end)()(...);
```

Этапы:
1. **Base85 (LPH85)**: 5 ASCII символов -> 4 байта little-endian (`<I4`). `z` = `!!!!!` = 0.
   Декодер нашли в `base85_decoder.py`. Наш тест: blob 31130 chars -> 24900 bytes binary.
2. **Range decoder `R(P)`**: кастомный арифметический декодер (похож на LZMA) с таблицами вероятностей `V`, функциями `Q`, `A`, `P`, `H`, `s`, `T`. Декомпрессит первый blob в Lua-код VM (второй этап загрузчика), второй blob – в байткод buffer.
3. **Buffer VM**: `buffer.fromstring(d)` – Luau buffer, затем `loadstring(n, "Luraph   ")` – загружает VM.
4. **VM** исполняет байткод из buffer через `R(d)`.

Без запуска range декодера в Luau окружении – **невозможно** получить исходный VM код.

### Вариант B (sample_v14_7_small.lua, 112KB) – OOP VM

```
return({W=nil,D=game,zw=function(l,N,P,W,R)local X;for Z=29,0B10010111,0x7A do X,P=l:Kw(P,W,Z,R,N);...
```

- Нет LPH blob'ов, вместо них – OOP: методы `:Kw`, `:V`, `:z`, `:N`, `:yN`, `:ON`, `:lN`, `:aN`, `:CN`, `:EN`, `:yw`, `:gt`, `:Bt`, `:Wt`
- Использует `buffer.readu8`, `readf64`, `readstring`, `EncodingService.DecompressBuffer`
- `k='r\u{65}\97\u{0064}f6\x34'` -> `readf64` (деобфускация юникодов `\u{65}`)
- 1596 mixed radix токенов (`0B10010111`, `0x7A`, `0B11__01`)
- 141 функция, 21 большая строка
- Game env: `D=game`

Это **новый режим Luraph для Roblox Luau**, где VM полностью на buffer API.

Старый SoA (`e[Q]`, `u[Q]`, `Y[Q]`, `L[Q]`, `H[Q]`) **больше не используется** – все старые deobfuscators ищут именно его и проваливаются.

### Анти-тампер

- `pcall` лайн-чек: `troll.lua:2611: attempt to index nil` – Luraph меняет line numbers и сравнивает. Байпасс в `anti_tamper_bypass.lua` (TechHog8984):
```lua
pcall = newcclosure(function(...)
  local results = {old_pcall(...)}
  if not results[1] then
    results[2] = results[2]:gsub(":(%d+)([:\r\n])", ":1%2")
  end
  return unpack(results)
end)
```
- Проверка `loadstring` и `string.dump` целостности через метатаблицу `__tostring` где `B=nil`

## Что удалось сдампить (на наших семплах)

- **static_analyzer_v14_7.py**: 
  - sample_small: score 80/100, техники: Mixed radix, EncodingService, OOP VM, big strings, game env
  - sample_big: score 100/100, LPH blob, range decoder, buffer, string.pack
- **base85_decoder.py**: успешно раскодировал base85 -> 24KB бинарь, но дальнейший range decode требует Lua исполнения (Luau).
- **mehCake**: без ключа 0 байт, с `--force` – 262 константы из тысяч, VM lifter skipped.
- **vfxecho**: анализ 9 сек, нашел `Uk`, `Ly`, `Ck` только в старых версиях, на 14.7 – 0 совпадений.
- **Lua hook dumper**: пробовали `lua5.1 anti_tamper_bypass.lua sample_big_1.lua` – падает потому что требует `buffer` и `game:GetService` которых нет в vanilla Lua, мы замокали, но `string.pack` использует Luau формат который Lua 5.1 не понимает полностью.

Итого: **ни один бесплатный инструмент не смог восстановить исходный Lua код** из v14.7 семплов.

## Ваши файлы

- `/home/user/drtye/lua.lua` сейчас содержит `yes\n` – это не Luraph, placeholder. Пожалуйста, загрузите реальный обфусцированный файл сюда (перезапишите `lua.lua` или добавьте новый файл в репозиторий).
- После загрузки запустите: `python3 deobfuscation_lab/full_pipeline.py путь_к_файлу.lua`

## Как проверить свой файл

```bash
cd /home/user/drtye/deobfuscation_lab

# 1. Статический анализ
python3 static_analyzer_v14_7.py ../lua.lua

# 2. Base85 декод
python3 base85_decoder.py ../lua.lua

# 3. Полный пайплайн (все инструменты)
python3 full_pipeline.py ../lua.lua

# 4. Попытка дампа через Lua (если есть luajit)
luajit anti_tamper_bypass.lua ../lua.lua
luajit vm_hook_dumper.lua ../lua.lua
```

Если ваш файл использует второй режим (OOP buffer), то понадобится **Roblox Studio Luau** или **Luau CLI** для исполнения, а не обычный Lua.

## Итоговая оценка безопасности Luraph v14.7

**Оценка: 9/10 против бесплатных инструментов, 7/10 против приватных**

- ✅ Против GitHub бесплатных деобфускаторов 2026 – **устойчив**. Ни один не дает полного деобфуската.
- ✅ Против YouTube гайдов – **устойчив**, видео удаляются по DMCA.
- ⚠️ Против платных Discord сервисов (Obscura, MoonSec) – **частично уязвим**. Они заявляют поддержку всех версий Luraph, включая 14.7, за $50-300. Мы не тестировали (требует оплату), но по описанию они делают Frida + LuaJIT dump + кастомный range decoder.
- ⚠️ Против опытного реверсера с Luau и Frida – **дамп возможен за 1-3 дня ручной работы**: нужно реализовать range decoder, buffer VM и opcode mapping вручную.

Рекомендации чтобы усилить ваш софт даже если Luraph снимут:

1. Добавьте **свой второй слой**: кастомный XOR поверх Luraph, со своим ключем, который проверяется сервером.
2. **Анти-deobfuscation**: проверяйте `getfenv`, `debug.getinfo`, `string.dump` на хуки, и крашьтесь если детект.
3. **Server-side validation**: всю критичную логику вынесите на сервер, клиент – только визуал.
4. **Обфусцируйте ключи**: не храните `SCRIPT_KEY` в открытом виде, генерируйте его из hardware ID.
5. **Используйте Luraph опции**: включите `anti-tamper`, `constant encryption`, `VM hardening` на максимум – у вас сейчас уже максимум судя по семплам.

Если дадите реальный файл – прогоню пайплайн и дам конкретный отчет по константам/байткоду.
