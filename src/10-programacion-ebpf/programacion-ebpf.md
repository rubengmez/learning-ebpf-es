# Capítulo 10. Programación en eBPF

Hasta ahora, en este libro, has aprendido mucho sobre eBPF y has visto muchos ejemplos de su uso en diversas aplicaciones. Pero ¿qué pasa si quieres implementar tus propias ideas basadas en eBPF? Este capítulo abordará las opciones que tienes al escribir tu propio código eBPF.

Como has aprendido al leer este libro, la programación en eBPF consta de dos partes:

- Escribir programas eBPF que se ejecutan en el núcleo
- Escribir código en espacio de usuario que gestiona los programas eBPF e interactúa con ellos

La mayoría de las bibliotecas y lenguajes de programación que se tratarán en este capítulo exigen que el programador gestione ambas partes a la vez y sea consciente de dónde se procesa cada contenido. Sin embargo, bpftrace es probablemente el lenguaje de programación en eBPF más sencillo, porque oculta esta distinción y hace que el programador no necesite prestar demasiada atención a ello.

## Bpftrace

Como se afirma en la página _README_ del proyecto, «`bpftrace` es un lenguaje avanzado de trazado para eBPF en Linux...... inspirado en awk y C, así como en trazadores predecesores como DTrace y SystemTap».

La herramienta de línea de comandos [bpftrace](https://github.com/iovisor/bpftrace) convierte los programas escritos en este lenguaje avanzado en código eBPF del núcleo y proporciona algunos resultados con formato en el terminal. Como usuario, en realidad no necesitas pensar en la división entre el núcleo y el espacio de usuario.

Puedes encontrar muchos ejemplos útiles de one-liners en la documentación del proyecto, entre los que se incluye un buen [tutorial](https://github.com/iovisor/bpftrace/blob/master/docs/tutorial_one_liners.md) que empieza con un sencillo script «Hello World» y te guía paso a paso hacia scripts más complejos que pueden trazar datos leídos de estructuras de datos del núcleo.

> Nota
>
> A través de la [hoja de referencia de bpftrace](https://www.brendangregg.com/BPF/bpftrace-cheat-sheet.html) de Brendan Gregg, puedes conocer las diversas funciones que ofrece bpftrace. Para profundizar más en `bpftrace` y BCC, consulta su libro [«Herramientas de rendimiento BPF»](https://www.brendangregg.com/bpf-performance-tools-book.html).

Como su propio nombre indica, bpftrace puede adjuntarse a eventos de trazado (también llamados eventos relacionados con perf), como kprobes, uprobes y tracepoints. Por ejemplo, puedes usar la opción `-l` para enumerar los puntos de trazado y kprobes disponibles en una máquina, como se muestra a continuación:

```bash
$ bpftrace -l "*execve*"
tracepoint:syscalls:sys_enter_execve
tracepoint:syscalls:sys_exit_execve
...
kprobe:do_execve_file
kprobe:do_execve
kprobe:__ia32_sys_execve
kprobe:__x64_sys_execve
...
```

Este ejemplo encontró todos los puntos de adjunción disponibles que contienen "execve". En la salida se puede ver que es posible adjuntarse al kprobe llamado `do_execve`. A continuación se muestra un script bpftrace de una sola línea para adjuntarse a ese evento:

```bash
bpftrace -e 'kprobe:do_execve { @[comm] = count(); }'
Attaching 1 probe...
^C
@[node]: 6
@[sh]: 6
@[cpuUsage.sh]: 18
```

La parte `{ @[comm] = count(); }` es el script adjunto a ese evento. Este ejemplo registra cuántas veces han activado el evento los distintos ejecutables.

bpftrace admite coordinar varios programas eBPF adjuntos a eventos distintos. Por ejemplo, el [script opensnoop.bt](https://github.com/iovisor/bpftrace/blob/master/tools/opensnoop.bt) puede informar de cuándo se abre un fichero. A continuación se muestra un resumen:

```bt
tracepoint:syscalls:sys_enter_open,
tracepoint:syscalls:sys_enter_openat
{
	@filename[tid] = args.filename;
}

tracepoint:syscalls:sys_exit_open,
tracepoint:syscalls:sys_exit_openat
/@filename[tid]/
{
	$ret = args.ret;
	$fd = $ret >= 0 ? $ret : -1;
	$errno = $ret >= 0 ? 0 : - $ret;

	printf("%-6d %-16s %4d %3d %s\n", pid, comm, $fd, $errno,
	    str(@filename[tid]));
	delete(@filename[tid]);
}
```

Este script define dos programas eBPF distintos, conectados respectivamente a dos puntos de trazado del núcleo distintos, situados en la entrada y la salida de las llamadas al sistema `open()` y `openat()`. (Adjuntarse al punto de entrada de una llamada al sistema significa que este script tiene la misma vulnerabilidad TOCTOU comentada en el capítulo anterior. Pero esto no le impide ser una herramienta útil; simplemente no deberías confiar en él como única línea de defensa con fines de seguridad). Ambas llamadas al sistema se utilizan para abrir ficheros y reciben el nombre de fichero como parámetro de entrada. El programa activado por la entrada de cualquiera de las dos llamadas al sistema almacena en caché ese nombre de fichero y lo guarda en un mapa en el que la clave es el ID del hilo actual. Cuando se activa el punto de trazado de salida, la línea `/@filename[tid]/` del script recupera el nombre de fichero almacenado en caché desde ese mapa.

Ejecutar el script produce la siguiente salida:

```bash
./opensnoop.bt
Attaching 6 probes...
Tracing open syscalls... Hit Ctrl-C to end.
PID COMM FD ERR PATH
297388 node 30 0 /home/liz/.vscode-server/data/User/
workspaceStorage/73ace3ed015
297360 node 23 0 /proc/307224/cmdline
297360 node 23 0 /proc/305897/cmdline
297360 node 23 0 /proc/307224/cmdline
```

Acabo de decirte que hay cuatro programas eBPF adjuntos a puntos de trazado, entonces ¿por qué esta salida muestra seis sondas? La respuesta es que la versión completa del programa contiene dos «sondas especiales» para las cláusulas BEGIN y END, utilizadas para inicializar y limpiar el script (de forma muy similar al lenguaje awk). Por brevedad, omití estas cláusulas aquí, pero puedes encontrarlas en el [código fuente en GitHub](https://github.com/iovisor/bpftrace/blob/master/tools/opensnoop.bt).

Si utilizas bpftrace, no necesitas conocer los programas y mapas subyacentes, pero para quienes hayan leído los capítulos anteriores de este libro, estos conceptos ya deberían resultarte familiares. Si te interesa ver los programas y mapas cargados en el núcleo cuando se ejecuta un programa bpftrace, puedes hacerlo fácilmente con bpftool (como viste en el capítulo 3). Esta es la salida que obtuve al ejecutar opensnoop.bt:

```bash
$ bpftool prog list
...
494: tracepoint name sys_enter_open tag 6f08c3c150c4ce6e gpl
        loaded_at 2022-11-18T12:44:05+0000 uid 0
        xlated 128B jited 93B memlock 4096B map_ids 254
495: tracepoint name sys_enter_opena tag 26c093d1d907ce74 gpl
        loaded_at 2022-11-18T12:44:05+0000 uid 0
        xlated 128B jited 93B memlock 4096B map_ids 254
496: tracepoint name sys_exit_open tag 0484b911472301f7 gpl
        loaded_at 2022-11-18T12:44:05+0000 uid 0
        xlated 936B jited 565B memlock 4096B map_ids 254,255
497: tracepoint name sys_exit_openat tag 0484b911472301f7 gpl
        loaded_at 2022-11-18T12:44:05+0000 uid 0
        xlated 936B jited 565B memlock 4096B map_ids 254,255

$ bpftool map list
254: hash flags 0x0
        key 8B value 8B max_entries 4096 memlock 331776B
255: perf_event_array name printf flags 0x0
        key 4B value 4B max_entries 2 memlock 4096B
```

Puedes ver claramente los cuatro programas de puntos de trazado, así como el mapa hash utilizado para almacenar en caché los nombres de fichero y el `perf_event_array` que transfiere los datos de salida del núcleo al espacio de usuario.

> Nota
>
> La utilidad bpftrace está construida sobre BCC, que has visto en otros lugares del libro y que presentaré más adelante en este capítulo. Los scripts de `bpftrace` se convierten en programas BCC y luego se compilan en tiempo de ejecución utilizando la cadena de herramientas LLVM/Clang.

Si quieres una herramienta de línea de comandos de medición del rendimiento basada en eBPF, [bpftrace](https://github.com/iovisor/bpftrace) probablemente puede satisfacer tus necesidades. Sin embargo, aunque bpftrace puede ser una herramienta potente para trazar con eBPF, no muestra todo el abanico de posibilidades que ofrece eBPF.

Para aprovechar todo el potencial de eBPF, necesitas escribir programas eBPF directamente para el núcleo y gestionar la parte de espacio de usuario. Ambos aspectos suelen poder escribirse en lenguajes de programación completamente distintos. Empecemos por las opciones de código eBPF que se ejecuta en el núcleo.

## Elección del lenguaje para eBPF en el núcleo

Los programas eBPF pueden escribirse directamente en código de bytes eBPF (consulta el artículo del blog de Cloudflare [«eBPF, Sockets, Hop Distance and manually writing eBPF assembly»](https://blog.cloudflare.com/epbf_sockets_hop_distance/) para ver un ejemplo), pero en la práctica la mayoría de los programas se compilan a código de bytes a partir de C o Rust. Los compiladores de estos lenguajes admiten generar código de bytes eBPF como salida objetivo.

> Nota
>
> El código de bytes eBPF no es adecuado para todos los lenguajes de compilación. Si el lenguaje implica componentes en tiempo de ejecución (como Go o la máquina virtual de Java), es muy probable que sea incompatible con el verificador de eBPF. Por ejemplo, es difícil imaginar cómo podría funcionar la recolección de basura de memoria junto con las comprobaciones del verificador sobre el uso seguro de la memoria. Del mismo modo, los programas eBPF deben ser monohilo, por lo que no se puede utilizar ninguna función de concurrencia del lenguaje.

Aunque [XDPLua](https://victornogueirario.github.io/xdplua/) no es realmente eBPF, es un proyecto interesante que propone escribir programas XDP en scripts Lua y ejecutarlos directamente en el núcleo. Sin embargo, la investigación preliminar de este proyecto sugiere que eBPF puede ofrecer mejor rendimiento y, a medida que eBPF se vuelve más potente con cada versión del núcleo (por ejemplo, ahora se pueden implementar bucles), no está claro que haya una gran ventaja a menos que alguien prefiera escribir código con scripts Lua.

Apuesto a que la mayoría de quienes eligen Rust para escribir código eBPF del núcleo también elegirán el mismo lenguaje para escribir el código de espacio de usuario, porque así las estructuras de datos compartidas no necesitan reescribirse. Pero esto no es obligatorio: puedes mezclar el código eBPF con cualquier lenguaje de espacio de usuario que elijas.

Los programadores que eligen escribir el código del núcleo en C también pueden elegir escribir el código de espacio de usuario en C (ya has visto muchos ejemplos de esto en este libro). Pero C es un lenguaje bastante de bajo nivel y exige que el programador gestione muchos detalles por su cuenta, especialmente la gestión de memoria. Aunque a algunas personas les resulta natural trabajar así, muchas prefieren escribir el código de espacio de usuario en otro lenguaje más avanzado. Sea cual sea el lenguaje que prefieras, querrás una biblioteca que ofrezca soporte para eBPF, de modo que no tengas que escribir directamente la interfaz de llamadas al sistema mencionada en el capítulo 3. En el resto de este capítulo hablaremos de las opciones de bibliotecas eBPF más populares en diversos lenguajes.

## BCC Python/Lua/C++

En el capítulo 2 te mostré el primer ejemplo «Hello World» con un programa en Python escrito con la biblioteca BCC. Este proyecto ha implementado muchas herramientas útiles de medición del rendimiento con la misma biblioteca (así como con la nueva implementación basada en libbpf que presentaré más adelante).

Además de la [documentación](https://github.com/iovisor/bcc/blob/master/docs/tutorial.md) que introduce cómo utilizar las herramientas BCC proporcionadas para medir el rendimiento, BCC también incluye una [guía de referencia](https://github.com/iovisor/bcc/blob/master/docs/reference_guide.md) y un [tutorial de programación en Python](https://github.com/iovisor/bcc/blob/master/docs/tutorial_bcc_python_developer.md) para ayudarte a desarrollar tus propias herramientas eBPF dentro de este framework.

El capítulo 5 abordó el enfoque de portabilidad de BCC, que consiste en compilar el código eBPF en tiempo de ejecución, garantizando así su compatibilidad con las estructuras de datos del núcleo de la máquina objetivo. En BCC, el código del programa eBPF del lado del núcleo se define como una cadena (o como el contenido de un fichero leído como cadena por BCC). Esta cadena se pasa a Clang para su compilación, pero antes BCC realiza cierto preprocesamiento sobre ella. De este modo puede ofrecer al programador atajos prácticos, algunos de los cuales ya has visto en este libro. Por ejemplo, estas son algunas líneas pertinentes del código de ejemplo _chapter2/hello_map.py_:

```python
# Este es un programa en Python que se ejecutará en el espacio de usuario.
#!/usr/bin/python3
from bcc import BPF
# La cadena program contiene el programa eBPF que se compilará y se cargará en el núcleo.
program = """
// BPF_RINGBUF_OUTPUT es una macro de BCC que define un búfer circular llamado output. Forma parte de la cadena del programa, por lo que es natural pensar que el búfer se define desde el punto de vista del núcleo. No lo pienses así por ahora; veamos primero el comentario de b["output"].open_ring_buffer(print_event).
BPF_RINGBUF_OUTPUT(output, 1);
...
int hello(void *ctx) {
    ...
    // Esta línea parece llamar a un método "ringbuf_output()" en un objeto llamado "output". Pero espera: ¡en C no existen los métodos de objetos! Aquí BCC hace un trabajo importante y expande esos métodos hasta las funciones auxiliares BPF subyacentes (https://github.com/iovisor/bcc/blob/14c5f99750cca211cbc620910ac574bb43f58d1d/src/cc/frontends/clang/b_frontend_action.cc#L959); en este caso, "bpf_ringbuf_output()".
    output.ringbuf_output(&data, sizeof(data), 0);

    return 0;
}
"""
# Aquí, la cadena del programa se reescribe como código C de BPF que Clang puede compilar. Esta línea también cargará el programa generado en el núcleo.
b = BPF(text=program)
...
# En ningún otro lugar del código se define el búfer circular llamado output, pero se puede acceder a él desde el código en espacio de usuario en Python. Cuando BCC preprocesa la línea BPF_RINGBUF_OUTPUT(output, 1); hace un doble trabajo, porque define el búfer circular tanto para la parte de espacio de usuario como para la del núcleo.
b["output"].open_ring_buffer(print_event)
...
```

Como muestra este ejemplo, BCC en esencia proporciona su propio lenguaje similar a C para la programación en BPF. Ofrece al programador comodidades para resolver problemas como las definiciones compartidas de estructuras entre el núcleo y el espacio de usuario, y proporciona atajos prácticos para encapsular funciones auxiliares BPF. Esto significa que, si eres nuevo en el ámbito de la programación en eBPF, sobre todo si ya dominas Python, BCC es una forma fácil de empezar.

> Nota
>
> Si quieres explorar la programación con BCC, [este tutorial para programadores de Python](https://github.com/iovisor/bcc/blob/master/docs/tutorial_bcc_python_developer.md) es un buen punto de partida que te permitirá conocer más características y funciones de BCC, que no presento en detalle debido a la limitación de espacio de este libro.

La documentación no lo dice con total claridad, pero BCC, además de admitir Python como lenguaje para la parte de espacio de usuario de las herramientas eBPF, también admite escribir herramientas en Lua y C++. En los [ejemplos](https://github.com/iovisor/bcc/tree/master/examples) proporcionados hay directorios _lua_ y _cpp_; si quieres probar este enfoque, puedes basarte en ellos para escribir tu propio código.

BCC puede resultar cómodo para el programador, pero debido a la ineficiencia de distribuir la cadena de herramientas del compilador junto con las utilidades (tema tratado con más profundidad en el capítulo 5), si deseas escribir herramientas listas para producción que vayas a distribuir, te recomiendo considerar algunas de las otras bibliotecas tratadas en este capítulo.

## C y Libbpf

Ya has visto en este libro muchos ejemplos de programas eBPF escritos en C, compilados a código de bytes eBPF con la cadena de herramientas LLVM. También has visto las extensiones añadidas para admitir BTF y CO-RE. Muchos programadores en C también están familiarizados con otro importante compilador de C, GCC, y les alegrará saber que [GCC a partir de la versión 10](https://ebpf.io/infrastructure/#gcc-compiler) también admite compilar con eBPF como objetivo; no obstante, en comparación con las funciones que ofrece LLVM aún quedan algunas diferencias.

Como se describió en el capítulo 5, CO-RE y _libbpf_ ofrecen un enfoque portable para la programación en eBPF sin necesidad de proporcionar una cadena de herramientas de compilación junto con cada herramienta eBPF. El proyecto BCC ha aprovechado precisamente esto: además del conjunto original de herramientas de trazado del rendimiento de BCC, ahora ha reescrito versiones de estas herramientas para aprovechar _libbpf_. Se considera en general que las versiones de las herramientas BCC reescritas basadas en _libbpf_ son la mejor opción, porque ocupan menos memoria (por ejemplo, Brendan Gregg [observó](https://github.com/iovisor/bcc/pull/2778#issuecomment-594202408) que la versión de opensnoop basada en _libbpf_ necesita unos 9 MB, mientras que la versión basada en Python necesita 80 MB) y no presentan el retraso de arranque durante la compilación.

Si se te da bien programar en C, utilizar _libbpf_ tendrá mucho sentido. Ya has visto muchos ejemplos de este tipo en este libro.

Para escribir tu propio programa _libbpf_ en C, lo mejor es empezar desde [_libbpf-bootstrap_](https://github.com/libbpf/libbpf-bootstrap) (¡ahora que ya has leído este libro!). Lee el [artículo del blog](https://nakryiko.com/posts/libbpf-bootstrap/) de Andrii Nakryiko para conocer la motivación tras este proyecto.

Además, existe una biblioteca llamada _[libxdp](https://github.com/xdp-project/xdp-tools)_, construida sobre _libbpf_, que facilita el desarrollo y la gestión de programas XDP. También forma parte de xdp-tools, junto con uno de mis recursos favoritos para aprender programación en eBPF: el [tutorial de XDP](https://github.com/xdp-project/xdp-tutorial). (En el episodio 13 del programa en directo [«eBPF y Cilium Office Hours»](https://www.youtube.com/watch?v=YUI78vC4qSQ), mírame tratar algunos ejemplos del tutorial de XDP.)

Pero C es un lenguaje de bajo nivel bastante exigente. Los programadores en C deben ocuparse de la gestión de memoria y del tratamiento de búferes, por lo que el código escrito es propenso a vulnerabilidades de seguridad, por no mencionar los fallos provocados por una gestión incorrecta de punteros. El verificador de eBPF ayuda en el lado del núcleo, pero no existe una protección equivalente para el código en espacio de usuario.

La buena noticia es que también hay bibliotecas para otros lenguajes de programación que interactúan con _libbpf_ o proporcionan una funcionalidad de reubicación similar para permitir escribir programas eBPF portables. Estas son algunas de las bibliotecas más populares.

### Go

El lenguaje Go se ha utilizado ampliamente en herramientas de infraestructura y nativas de la nube, por lo que utilizarlo para escribir código eBPF también es lo natural.

> Nota
>
> [Este artículo de Michael Kashin](https://networkop.co.uk/post/2021-03-ebpf-intro/) compara desde otro ángulo las distintas bibliotecas eBPF de Go.

### Gobpf

El proyecto [Gobpf](https://github.com/iovisor/gobpf) fue probablemente la primera implementación Golang auténtica y forma parte de Iovisor junto a BCC. Sin embargo, lleva un tiempo sin mantenimiento activo y, cuando escribo estas líneas, todavía hay gente [debatiendo si abandonarlo](https://github.com/iovisor/gobpf/issues/304), así que ten esto en cuenta al elegir una biblioteca.

### Ebpf-go

Como parte del proyecto Cilium, la [biblioteca eBPF para Go](https://github.com/cilium/ebpf) se utiliza ampliamente (encontré unas 10.000 referencias en GitHub y el proyecto tiene casi 4.000 estrellas). Proporciona funciones prácticas para gestionar y cargar programas eBPF y mapas, incluido soporte para CO-RE, todo ello implementado en Go puro.

Con esta biblioteca puedes elegir compilar los programas eBPF a código de bytes y usar una herramienta llamada [bpf2go](https://pkg.go.dev/github.com/cilium/ebpf/cmd/bpf2go) para incrustar el código de bytes en el código fuente Go. Como parte del paso de compilación, necesitarás usar el compilador LLVM/Clang para generar ese código. Una vez compilado el código Go, puedes publicar un único binario Go que contenga el código de bytes eBPF, portable entre distintos núcleos y sin dependencias más allá del propio núcleo Linux.

La biblioteca _cilium/ebpf_ también admite cargar y gestionar programas eBPF construidos como ficheros ELF independientes (como los ejemplos _\*.bpf.o_ de este libro).

Al escribir estas líneas, la biblioteca _cilium/ebpf_ admite eventos perf para trazado, incluidos los relativamente nuevos eventos fentry, así como una gran cantidad de tipos de programas de red (como XDP y la adjunción a sockets de cgroup).

En el [directorio de ejemplos del proyecto cilium/ebpf](https://github.com/cilium/ebpf/tree/main/examples), verás que el código C de los programas del núcleo y el código correspondiente de espacio de usuario en Go están en el mismo directorio:

- Los ficheros C empiezan con `// +build ignore`, que indica al compilador de Go que los ignore. Al escribir estas líneas, estamos llevando a cabo una actualización para utilizar en su lugar los marcadores de compilación más nuevos del tipo `//go:build`.

- Los ficheros de espacio de usuario incluyen una línea como la siguiente, que indica al compilador de Go que invoque la herramienta bpf2go sobre los ficheros C:

  ```go
  //go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc $BPF_CLANG -cflags $BPF_CFLAGS bpf <C filename> -- -I../headers
  ```

  Ejecutar `go:generate` sobre el paquete reconstruye el programa eBPF y regenera el framework en un solo paso.

Muy similar a `bpftool gen skeleton` presentado en el capítulo 5, `bpf2go` genera código de framework para manipular objetos eBPF, minimizando así el código de espacio de usuario que necesitas escribir tú mismo (solo que genera código Go en lugar de código C). El fichero de salida también incluye el fichero objeto _.o_ que contiene el código de bytes.

De hecho, `bpf2go` genera dos versiones del fichero de código de bytes _.o_, una para arquitecturas big-endian y otra para little-endian. También genera dos ficheros _.go_ correspondientes y utiliza la versión correcta según la plataforma objetivo en tiempo de compilación. Por ejemplo, en el [ejemplo kprobe de cilium/ebpf](https://github.com/cilium/ebpf/tree/main/examples/kprobe), los ficheros generados automáticamente son:

- Los ficheros ELF _bpf_bpfeb.o_ y _bpf_bpfel.o_ que contienen el código de bytes eBPF
- Los ficheros _bpf_bpfeb.go_ y _bpf_bpfel.go_ definen las estructuras y funciones Go correspondientes a los mapas, programas y enlaces definidos en el código de bytes.

Puedes relacionar los objetos definidos en el código Go autogenerado con el código C que lo generó. Estos son los objetos definidos en el código C de ese ejemplo kprobe:

```c
struct bpf_map_def SEC("maps") kprobe_map = {
...
};

SEC("kprobe/sys_execve")
int kprobe_execve() {
...
}
```

El código Go autogenerado incluye estructuras que representan todos los mapas y programas (en este caso, solo hay un mapa y un programa):

```c
type bpfMaps struct {
    KprobeMap *ebpf.Map `ebpf:"kprobe_map"`
}
type bpfPrograms struct {
    KprobeExecve *ebpf.Program `ebpf:"kprobe_execve"`
}
```

Los dos nombres, KprobeMap y KprobeExecve, proceden de los nombres de mapa y programa utilizados en el código C. Estos objetos se combinan en una estructura `bpfObjects` que representa todo lo cargado en el núcleo:

```go
type bpfObjects struct {
    bpfPrograms
    bpfMaps
}
```

A continuación, puedes utilizar estas definiciones de objetos y las funciones autogeneradas relacionadas en tu código Go de espacio de usuario. Para que te hagas una idea de lo que esto puede implicar, aquí tienes un extracto, basado en la misma función principal del ejemplo kprobe (con omisión del tratamiento de errores por brevedad):

```go
objs := bpfObjects{}
// Carga todos los objetos BPF incrustados como código de bytes en el bpfObjects definido por el código autogenerado que acabo de mostrar.
loadBpfObjects(&objs, nil)
defer objs.Close()
// Adjunta el programa al kprobe sys_execve.
kp, _ := link.Kprobe("sys_execve", objs.KprobeExecve, nil)
defer kp.Close()
// Configura un temporizador para que el código consulte el mapa una vez por segundo.
ticker := time.NewTicker(1 * time.Second)
defer ticker.Stop()

for range ticker.C {
    var value uint64
    // Lee un elemento del mapa.
    objs.KprobeMap.Lookup(mapKey, &value)
    log.Printf("%s called %d times\n", fn, value)
}
```

En el directorio cilium/ebpf hay otros ejemplos que puedes usar como referencia e inspiración.

### Libbpfgo

El [proyecto libbpfgo](https://github.com/aquasecurity/libbpfgo) de Aqua Security implementa envoltorios Go sobre el código C de _libbpf_, proporciona utilidades para cargar y adjuntar programas, y utiliza características propias de Go como los canales (channel) para recibir eventos. Como está construido sobre _libbpf_, admite CO-RE.

A continuación se muestra un ejemplo extraído del _README_ de _libbpfgo_, que ofrece una buena visión de alto nivel de las funcionalidades de esta biblioteca:

```go
// Lee el código de bytes eBPF desde el fichero de objeto.
bpfModule := bpf.NewModuleFromFile(bpfObjectPath)
// Carga el código de bytes eBPF en el núcleo.
bpfModule.BPFLoadObject()

// Manipula las entradas del mapa eBPF.
mymap, _ := bpfModule.GetMap("mymap")
mymap.Update(key, value)

// A los programadores de Go les gustará recibir en un canal los datos procedentes del búfer circular o del búfer perf, una característica del lenguaje diseñada para gestionar eventos asíncronos.
rb, _ := bpfModule.InitRingBuffer("events", eventsChannel, buffSize)
rb.Start()
e := <-eventsChannel
```

Esta biblioteca se creó para el [proyecto de seguridad Tracee](https://github.com/aquasecurity/tracee) de Aqua y también la utilizan otros proyectos, como [Parca](https://github.com/parca-dev/parca-agent) de Polar Signals, que ofrece análisis del rendimiento de CPU basado en eBPF. La única preocupación con el enfoque de este proyecto es la frontera CGo entre el código C de _libbpf_ y Go, que puede provocar problemas de rendimiento y de otro tipo. (El artículo de Dave Cheney de 2016 [«CGO no es Go»](https://dave.cheney.net/2016/01/18/cgo-is-not-go) ofrece un buen resumen de los problemas relacionados con la frontera CGo.)

Aunque Go lleva casi una década siendo el lenguaje establecido para gran parte de la programación de infraestructura, cada vez más desarrolladores prefieren recientemente utilizar Rust.

## Rust

Rust se utiliza cada vez más para construir herramientas de infraestructura. Rust permite el acceso de bajo nivel de C, pero con la ventaja adicional de la seguridad de memoria. De hecho, Linus Torvalds confirmó en [2022](https://lwn.net/Articles/908347/) que el propio núcleo Linux empezaría a adoptar código Rust, y la versión [6.1](https://lwn.net/Articles/910762/) publicada recientemente ya admite Rust de forma preliminar.

Como ya comenté antes en este capítulo, Rust puede compilarse a código de bytes eBPF, lo que significa que (con el soporte adecuado de bibliotecas) el código de espacio de usuario y del núcleo de una herramienta eBPF se puede escribir en Rust.

Hay varias opciones para el desarrollo en eBPF con Rust: _libbpf-rs_, _Redbpf_ y Aya.

### Libbpf-rs

[Libbpf-rs](https://docs.rs/libbpf-rs/latest/libbpf_rs/) forma parte del proyecto libbpf y proporciona un envoltorio Rust para el código C de libbpf, de modo que puedes escribir en Rust la parte de espacio de usuario del código eBPF. Como se puede ver en los [ejemplos](https://github.com/libbpf/libbpf-rs/tree/master/examples) del proyecto, el propio programa eBPF está escrito en C.

> Nota
>
> En el proyecto [_libbpf-bootstrap_](https://github.com/libbpf/libbpf-bootstrap) hay más ejemplos que utilizan el lenguaje Rust; si quieres probar a construir tu propio código con este crate, estos ejemplos pueden ayudarte a empezar rápidamente.

Este crate ayuda a integrar programas eBPF en proyectos basados en Rust, pero no satisface el deseo de muchos de escribir el código del núcleo en Rust. Veamos otros proyectos que sí hacen posible este deseo.

### Redbpf

[Redbpf](https://github.com/foniod/redbpf) es un conjunto de crates de Rust que interactúan con libbpf, desarrollado como parte de foniod, un agente de monitorización de seguridad basado en eBPF.

Redbpf se desarrolló antes de que Rust pudiera compilarse a código de bytes eBPF, por lo que utilizaba un [proceso de compilación en varios pasos](https://blog.redsift.com/labs/oxidised-ebpf-ii-taming-llvm/), que incluye compilar desde Rust a código intermedio LLVM (bitcode) y luego usar la cadena de herramientas LLVM para generar código de bytes eBPF en formato ELF. Redbpf admite diversos tipos de programas, incluidos tracepoints, kprobes y uprobes, XDP, TC y algunos eventos de socket.

A medida que el compilador de Rust rustc adquirió la capacidad de generar directamente código de bytes eBPF, un proyecto llamado Aya aprovechó esa capacidad. Al escribir estas líneas, según el [sitio web de la comunidad en ebpf.io](https://ebpf.io/infrastructure/#ebpf-libraries), Aya se considera un proyecto «emergente», mientras que Redbpf aparece como proyecto principal, pero en mi opinión personal la tendencia parece dirigirse hacia Aya.

### Aya

[Aya](https://aya-rs.dev/book/) está construido directamente a nivel de llamada al sistema de Rust, por lo que no depende de _libbpf_ (ni de BCC ni de la cadena de herramientas LLVM). Pero sí admite el formato BTF y, al igual que _libbpf_, admite la reubicación (como se describió en el capítulo 5), por lo que ofrece la misma capacidad que CO-RE: compilar una vez y ejecutar en otros núcleos. Al escribir estas líneas, admite una gama más amplia de tipos de programas eBPF que _Redbpf_, incluidos eventos de trazado/perf, XDP y TC, cgroups y adjunciones LSM.

Como ya mencioné, el compilador de Rust también admite [compilar a código de bytes eBPF](https://github.com/rust-lang/rust/pull/79608), por lo que este lenguaje puede utilizarse para la programación en eBPF tanto en el núcleo como en el espacio de usuario.

> Nota
>
> En Rust se pueden escribir de forma nativa el código del núcleo y el de espacio de usuario sin dependencias intermedias de LLVM, lo que ha atraído la atención de los programadores en Rust. En GitHub hay una interesante [discusión](https://github.com/lockc-project/lockc/issues/49#issuecomment-971809300) sobre por qué los desarrolladores del [proyecto lockc](https://github.com/lockc-project/lockc) (un proyecto basado en eBPF que utiliza ganchos LSM para mejorar la seguridad de las cargas de trabajo en contenedores) decidieron migrar su proyecto de libbpf-rs a Aya.

El proyecto incluye [aya-tool](https://aya-rs.dev/book/aya/aya-tool/), una utilidad para generar definiciones de estructuras Rust que coinciden con las estructuras de datos del núcleo, para que no tengas que escribirlas tú mismo.

El proyecto Aya hace mucho hincapié en la experiencia del desarrollador, para que los recién llegados puedan empezar fácilmente. Teniendo esto en cuenta, el [«libro de Aya»](https://aya-rs.dev/book/) es una introducción muy legible que incluye algunos buenos ejemplos de código, con útiles comentarios explicativos.

Para que te hagas una idea sencilla del código eBPF en Rust, a continuación se muestra el ejemplo básico de XDP de Aya que permite todo el tráfico:

```rust
// Esta línea define el nombre de la sección, el equivalente en C de SEC("xdp/myapp").
#[xdp(name="myapp")]
pub fn myapp(ctx: XdpContext) -> u32 {
    // El programa eBPF llamado myapp llama a la función try_myapp para procesar el paquete de red recibido por XDP.
    match unsafe { try_myapp(ctx) } {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}
// La función try_myapp registra el hecho de que se ha recibido un paquete y siempre devuelve XDP_PASS, indicando al núcleo que procese el paquete normalmente.
unsafe fn try_myapp(ctx: XdpContext) -> Result<u32, u32> {
    info!(&ctx, "received a packet");
    Ok(xdp_action::XDP_PASS)
}
```

Como en los ejemplos basados en C que hemos visto en este libro, el programa eBPF se compila a un fichero objeto ELF. La diferencia es que Aya utiliza el compilador de Rust en lugar de Clang para crear ese fichero.

Aya también genera código para las actividades de espacio de usuario consistentes en cargar el programa eBPF en el núcleo y adjuntarlo a eventos. A continuación se muestran algunas líneas clave de la parte de espacio de usuario del mismo ejemplo básico:

```rust
// Lee el código de bytes eBPF desde el fichero objeto ELF generado por el compilador.
let mut bpf = Bpf::load(include_bytes_aligned!(
"../../target/bpfel-unknown-none/release/myapp"
))?;
// Busca en el código de bytes el programa llamado myapp.
let program: &mut Xdp = bpf.program_mut("myapp").unwrap().try_into()?;
// Cárgalo en el núcleo.
program.load()?;
// Adjúntalo al evento XDP de la interfaz de red especificada.
program.attach(&opt.iface, XdpFlags::default())
```

Si eres programador en Rust, te recomiendo encarecidamente que consultes con más detalle [otros ejemplos](https://aya-rs.dev/book/start/) del «libro de Aya». Kong también publicó un buen [artículo](https://konghq.com/blog/engineering/writing-an-ebpf-xdp-load-balancer-in-rust) sobre cómo escribir un equilibrador de carga XDP con Aya.

> Nota
>
> Los mantenedores de Aya Dave Tucker y Alessandro Decina participaron conmigo en el [episodio 25 del programa en directo «eBPF y Cilium Office Hours»](https://www.youtube.com/watch?v=TQ0ou-eFLAk), en el que demostraron y presentaron la programación en eBPF con Aya.

### Rust-bcc

[Rust-bcc](https://github.com/rust-bpf/rust-bcc) imita las vinculaciones Rust que proporciona el proyecto BCC para Python, junto con algunas implementaciones en Rust de [herramientas](https://github.com/rust-bpf/bpf-tools) de trazado de BCC.

## Pruebas de programas BPF

Hay un comando `bpf()` [`BPF_PROG_RUN`](https://docs.kernel.org/bpf/bpf_prog_run.html) que permite ejecutar programas eBPF desde el espacio de usuario para realizar pruebas.

`BPF_PROG_RUN` (actualmente) solo es aplicable a un subconjunto de tipos de programas BPF, la mayoría relacionados con la red.

También puedes conocer el rendimiento de los programas eBPF a través de algunas estadísticas integradas. Ejecuta el siguiente comando para activarlo:

```bash
$ sysctl -w kernel.bpf_stats_enabled=1
```

Esto mostrará información adicional sobre los programas en la salida de `bpftool`, como se muestra a continuación:

```bash
$ bpftool prog list
...
2179: raw_tracepoint name raw_tp_exec tag 7f6d182e48b7ed38 gpl
		# La línea siguiente está en negrita
        run_time_ns 316876 run_cnt 4
        loaded_at 2023-01-09T11:07:31+0000 uid 0
        xlated 216B jited 264B memlock 4096B map_ids 780,777
        btf_id 953
        pids hello(19173)
```

Las estadísticas adicionales se muestran en negrita; aquí se muestra que este programa se ejecutó cuatro veces y tardó en total unos 300 microsegundos.

> Nota
>
> Infórmate más en la charla de Quentin Monnet en FOSDEM 2020 titulada [«Herramientas y mecanismos para depurar programas BPF»](https://archive.fosdem.org/2020/schedule/event/debugging_bpf/).

## Varios programas eBPF

Los programas eBPF son funciones adjuntas a eventos del núcleo. Muchas aplicaciones necesitan trazar varios eventos para lograr sus objetivos. Ya te presenté al principio de este capítulo la versión con bpftrace; verás que adjunta programas BPF a cuatro puntos de trazado de llamadas al sistema distintos:

- `syscall_enter_open`
- `syscall_exit_open`
- `syscall_enter_openat`
- `syscall_exit_openat`

Estos son los puntos de entrada y salida del núcleo para gestionar las llamadas al sistema `open()` y `openat()`. Ambas llamadas al sistema pueden utilizarse para abrir ficheros, y la herramienta opensnoop traza ambas.

Pero ¿por qué es necesario trazar tanto la entrada como la salida de estas llamadas al sistema? Se utiliza el punto de entrada porque en ese punto están disponibles los parámetros de la llamada al sistema, que incluyen el nombre de fichero y cualquier flag pasado a la llamada al sistema `open[at]`. Pero en esta fase es demasiado pronto para saber si el fichero se abrirá correctamente. Esto explica por qué es necesario adjuntar también programas eBPF en el punto de salida.

Si echas un vistazo a la [versión de opensnoop de _libbpf-tools_](https://github.com/iovisor/bcc/blob/master/libbpf-tools/opensnoop.c), verás que solo hay un programa de espacio de usuario, que carga los cuatro programas eBPF en el núcleo y los adjunta a sus respectivos eventos. Los programas eBPF en sí son básicamente independientes, pero se coordinan entre sí mediante mapas eBPF.

Una aplicación compleja podría necesitar añadir y eliminar programas eBPF dinámicamente durante un periodo prolongado. Para una aplicación dada, incluso podría no haber un número fijo de programas eBPF. Por ejemplo, Cilium adjunta programas eBPF a cada interfaz de red virtual; en un entorno Kubernetes, estas interfaces aumentan y disminuyen dinámicamente a medida que cambia el número de pods en ejecución.

La mayoría de las bibliotecas de este capítulo gestionan automáticamente varios programas eBPF. Por ejemplo, _libbpf_ y _ebpf-go_ generan código de framework que, con una única llamada a una función, puede leer el código de bytes desde un fichero objeto o un búfer y cargar todos los programas y mapas. También pueden generar funciones más granulares para que puedas manipular programas y mapas por separado.

## Resumen

La inmensa mayoría de las personas que utilizan herramientas basadas en eBPF no necesitan escribir código eBPF por sí mismas, pero si descubres que quieres implementar algo tú mismo, tienes muchas opciones. Es un ámbito en constante cambio, así que cuando leas esto es muy probable que ya existan nuevas bibliotecas y frameworks de lenguajes, o que ya se haya llegado a un consenso sobre algunas de las bibliotecas que destaco en este capítulo. Puedes encontrar la lista más reciente de los principales proyectos de lenguajes en torno a eBPF en la [página de infraestructura de la lista de proyectos importantes de ebpf.io](https://ebpf.io/infrastructure/).

Para recopilar rápidamente información de trazado, `bpftrace` es una opción muy valiosa.

Para obtener mayor flexibilidad y control, si estás familiarizado con Python y no te importa el paso de compilación que ocurre en tiempo de ejecución, BCC es una forma rápida de construir herramientas eBPF.

Si el código eBPF que escribes necesita distribuirse y portarse ampliamente entre distintas versiones del núcleo, es posible que necesites aprovechar CO-RE. Al escribir estas líneas, los frameworks de espacio de usuario que admiten CO-RE incluyen _libbpf_ en C, _cilium/ebpf_ y _libbpfgo_ en Go, y Aya en Rust.

Para más consejos, te recomiendo encarecidamente que te unas al Slack de eBPF y plantees allí tus preguntas. Es posible que encuentres en esa comunidad a muchos mantenedores de estas bibliotecas de lenguajes.

## Ejercicios

Si quieres probar una o varias de las bibliotecas tratadas en este capítulo, «Hello World» siempre es un buen comienzo:

1. Utiliza una o varias de las bibliotecas que elijas para escribir un programa de ejemplo «Hello World» que produzca un sencillo mensaje de trazado.
2. Utiliza `llvm-objdump` para comparar el código de bytes generado con el ejemplo «Hello World» del capítulo 3. ¡Descubrirás que hay muchas similitudes!
3. Como se describió en el capítulo 4, puedes utilizar `strace -e bpf` para ver cuándo se realiza la llamada al sistema `bpf()`. Pruébalo en tu programa «Hello World» y comprueba si su comportamiento coincide con lo que esperas.
