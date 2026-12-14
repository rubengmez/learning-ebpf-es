# Aprender eBPF — Traducción al español

Traducción al español (de España) de [_Learning eBPF_](https://isovalent.com/books/learning-ebpf/), el libro de Liz Rice publicado por O'Reilly. Se ha tomado como base estructural la traducción china de la comunidad ([binw666/learning-ebpf-translation](https://github.com/binw666/learning-ebpf-translation)), que convierte el libro en un sitio [mdBook](https://rust-lang.github.io/mdBook/): capítulos en Markdown, figuras extraídas, notas al pie y avisos de tipo `NOTE`/`TIP`/`WARNING`.

El contenido de cada capítulo se ha traducido completo al castellano peninsular, manteniendo intactos los bloques de código, los comandos y la salida de las herramientas, tal y como exige un libro técnico de programación de sistemas.

## Estructura

- `src/` — capítulos del libro (prefacio + 11 capítulos), con sus figuras.
- `theme/` — tema del índice lateral (`mdbook-pagetoc`).
- `book.toml` — configuración de mdBook (`language = "es"`, preprocessores `alerts` y `pagetoc`).
- `.github/workflows/mdbook.yml` — despliegue automático en GitHub Pages.

## Lectura en línea

Al publicar en la rama `master`, el sitio se genera con mdBook y se despliega en GitHub Pages.

## Aviso

_La obra original, Learning eBPF, © Liz Rice / O'Reilly Media. El código de ejemplo de la autora se publica en [github.com/lizrice/learning-ebpf](https://github.com/lizrice/learning-ebpf) bajo licencia Apache-2.0. Esta traducción se comparte con fines de estudio, sin ánimo comercial y con atribución a la obra y a la traducción china de partida; si algún titular considera que debe retirarse, se hará._

## Glosario de traducción

Criterios terminológicos aplicados en todo el libro (español de España):

| Inglés | Español |
|---|---|
| kernel | núcleo (de Linux) |
| user space | espacio de usuario |
| eBPF verifier | verificador de eBPF |
| eBPF map | mapa de eBPF |
| to attach | adjuntar; attachment: adjunción |
| hook | gancho |
| probe (kprobe, uprobe) | sonda (se mantiene el término técnico en código) |
| tracing / trace | trazado / traza |
| load (a program) | cargar un programa |
| bytecode | bytecode (sin traducir) |
| file | fichero |
| computer | ordenador |
