# HW6 modern computer networks

перехватчик DNS и ICMP для traceroute
Для домена `kubik.music` ответы подменяются так, чтобы маршрут
проходил через IP-адреса, связанные со строками кастомной песни

Запуск (от root):

```bash
sudo python3 interceptor.py <iface1> <iface2>
```

Проверка:

```bash
traceroute kubik.music
```
