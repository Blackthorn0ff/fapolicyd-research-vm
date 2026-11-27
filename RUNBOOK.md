# RUNBOOK — Развёртывание испытательного стенда и запуск замеров на ВМ

Руководство по воспроизведению стендовых испытаний `fapolicyd` на двух изолированных виртуальных машинах **Oracle VirtualBox** с идентичными вычислительными ресурсами.

## 1. Параметры виртуальных машин (Таблица 2 статьи)

| Параметр | `vm-alt-p11` (ALT Server 11.1) | `vm-redos-8` (РЕД ОС 8) |
|---|---|---|
| ОС и ядро | ALT Server 11.1 (Mendelevium, p11), `6.12.74-6.12-alt1` | RED OS 8.0.3 Minimal, `6.12.92-1.red80.x86_64` |
| Вычислительные ресурсы | 2 vCPU, 4096 МБ ОЗУ, 40 ГБ VDI (`ext4`), без GUI/аудио/USB | 2 vCPU, 4096 МБ ОЗУ, 40 ГБ VDI (`ext4`), без GUI/аудио/USB |
| Проброс SSH (NAT) | `127.0.0.1:2221 -> :22` | `127.0.0.1:2222 -> :22` |
| Пакетный менеджер | `apt-rpm` (`rpm-4.13.0.1-alt45`) | `dnf-rpm` (`rpm-4.18.2-7.red80`) |
| Версия `fapolicyd` / Python | `fapolicyd-1.3.3-alt2` / `python3-3.12.13` | `fapolicyd-1.6-1.red80` / `python3-3.11.15` |

> **Меры предосторожности:** перед запуском тестов снимите эталонный снимок состояния (Snapshot) обеих ВМ. Не включайте `systemctl enable --now fapolicyd` с `integrity = sha256` на ALT Server 11.1 до наполнения `/etc/fapolicyd/trust.d/` дайджестами SHA-256 системных каталогов. Все стендовые скрипты выполняют запуск демона под `timeout` и автоматически восстанавливают `/etc/fapolicyd` в блоке `finally`.

## 2. Подготовка гостевых ОС

На **ALT Server 11.1** (`vm-alt-p11`):
```bash
apt-get update
apt-get install -y fapolicyd python3 rpm openssh-server gawk
systemctl enable --now sshd
systemctl disable --now fapolicyd 2>/dev/null || true
```

На **РЕД ОС 8** (`vm-redos-8`):
```bash
dnf makecache
dnf install -y fapolicyd python3 rpm openssh-server gawk
systemctl enable --now sshd
systemctl disable --now fapolicyd 2>/dev/null || true
```

Настройте вход по SSH-ключу для `root@127.0.0.1` на портах `2221` и `2222` и создайте снимок состояния обеих ВМ, затем запустите ВМ в фоновом режиме (`Headless`).

## 3. Прогон стендовых испытаний с хоста

```bash
# 1. Прогон 30 сценариев обхода (4 режима x 2 ОС = 240 вердиктов), К4–К7 и 9 точек кривой кэша:
python scripts/run_vm_benchmark.py

# 2. Сбалансированный прогон К1–К3 (все 6 перестановок режимов целостности x 5 зачётных серий):
python scripts/run_k123_counterbalanced.py

# 3. Пересчёт статистических таблиц и построение иллюстраций (300 DPI):
python scripts/reproduce_all.py
```
