# Capítulo 7. Tipos de programa y de adjunción en eBPF

En los capítulos anteriores, viste muchos ejemplos de programas eBPF y puede que te hayas dado cuenta de que se adjuntan a distintos tipos de eventos. Mostré algunos ejemplos adjuntos a un kprobe, pero en otros ejemplos mostré programas XDP que procesan paquetes de red recién llegados. Estos son solo dos de los numerosos puntos de adjunción del núcleo. En este capítulo, examinaremos más a fondo los distintos tipos de programa y cómo se adjuntan a eventos diferentes.

> Nota
>
> Puedes compilar y ejecutar los ejemplos de este capítulo con el código y las instrucciones de [github.com/lizrice/learning-ebpf](https://github.com/lizrice/learning-ebpf). El código de este capítulo está en el directorio _chapter7_.
>
> En el momento de redactar este texto, ciertos ejemplos no son compatibles con procesadores ARM. Consulta el fichero _README_ del directorio _chapter7_ para obtener más detalles y recomendaciones.

En la actualidad, [uapi/linux/bpf.h](https://elixir.bootlin.com/linux/v5.19.14/source/include/uapi/linux/bpf.h) enumera alrededor de 30 tipos de programa y más de 40 tipos de adjunción. El tipo de adjunción define de forma más concreta dónde se adjunta el programa; para muchos tipos de programa, el tipo de adjunción puede deducirse del tipo de programa, pero ciertos tipos de programa pueden adjuntarse a varios puntos distintos del núcleo, por lo que también hay que especificar el tipo de adjunción.

Como sabes, este libro no es un manual de referencia, así que no voy a cubrir todos los tipos de programa eBPF. En cualquier caso, cuando estés leyendo este libro, ¡es muy posible que ya se hayan añadido tipos nuevos!

## Parámetros de contexto del programa

Todos los programas eBPF aceptan un parámetro de contexto de tipo puntero, pero la estructura a la que apunta depende del tipo de evento que los activa. El programador eBPF tiene que escribir programas que acepten el tipo de contexto correspondiente; si el evento es un tracepoint y no un paquete de red, tratar el parámetro de contexto como si apuntara a un paquete de red no tiene ningún sentido. Definir tipos de programa distintos permite al verificador garantizar que la información de contexto se trata correctamente y aplicar las reglas sobre qué funciones auxiliares están permitidas.

Todos los programas eBPF aceptan un puntero como parámetro de contexto, pero la estructura a la que apunta depende del tipo de evento que activa el programa. El programador eBPF tiene que escribir programas que acepten el tipo de contexto adecuado; si el evento es un tracepoint y no un paquete de red, tratar el parámetro de contexto como si apuntara a un paquete de red no tiene ningún sentido. Definir tipos de programa distintos permite al verificador garantizar que la información de contexto se trata correctamente y aplicar las reglas sobre qué funciones auxiliares están permitidas.

> Nota
>
> Para profundizar en los detalles de los datos de contexto que se pasan a los distintos tipos de programa BPF, consulta [este artículo de Alan Maguire en el blog de Oracle](https://elixir.bootlin.com/linux/v5.19.14/source/include/uapi/linux/bpf.h).
>
> (Nota del traductor: este enlace puede ser incorrecto; el autor lo corregirá)

## Funciones auxiliares y valores de retorno

Como viste en el capítulo anterior, el verificador comprueba que todas las funciones auxiliares que utiliza un programa son compatibles con su tipo de programa. El ejemplo del capítulo anterior demostraba que la función auxiliar **bpf_get_current_pid_tgid()** no está permitida en un programa XDP. Cuando se reciben paquetes y se activa el gancho XDP, no interviene ningún proceso o hilo del espacio de usuario, por lo que llamar a esa función para averiguar el ID del proceso y del hilo actuales no tiene ningún sentido en este caso.

El tipo de programa también determina el significado del valor de retorno del programa. Tomando de nuevo XDP como ejemplo, el valor de retorno le dice al núcleo cómo va a tratar el paquete una vez que el programa eBPF lo ha procesado: puede incluir pasarlo a la pila de protocolos de red, descartarlo o redirigirlo a otra interfaz. Cuando un programa eBPF se activa al alcanzarse un tracepoint determinado (en el que no interviene ningún paquete de red), esos códigos de retorno no tienen ningún significado.

Hay un [manual sobre las funciones auxiliares](https://man7.org/linux/man-pages/man7/bpf-helpers.7.html) (debido a la evolución continua del subsistema BPF, es razonable que el manual no sea completo).

Puedes usar el comando **bpftool feature** para obtener una lista de las funciones auxiliares disponibles para cada tipo de programa en tu versión del núcleo. Muestra la configuración del sistema y enumera todos los tipos de programa y tipos de mapa disponibles, e incluso enumera todas las funciones auxiliares compatibles con cada tipo de programa.

Las funciones auxiliares se consideran parte de la UAPI (la interfaz estable externa del núcleo Linux). Esto significa que, una vez definida una función auxiliar en el núcleo, no cambiará en el futuro, aunque cambien las funciones y estructuras de datos internas del núcleo.

A pesar del riesgo de que cambien entre versiones del núcleo, los programadores eBPF necesitan poder acceder a algunas funciones internas desde un programa eBPF. Esto se consigue con un mecanismo denominado funciones del núcleo BPF o [kfuncs](https://docs.kernel.org/bpf/kfuncs.html).

## Kfuncs

Las kfuncs permiten registrar funciones internas del núcleo en el subsistema BPF para que el verificador permita llamarlas desde programas eBPF. Para cada tipo de programa eBPF al que se le permite llamar una kfunc determinada, se realiza el registro correspondiente.

A diferencia de las funciones auxiliares, las kfuncs no ofrecen garantías de compatibilidad, por lo que el programador eBPF debe tener en cuenta la posibilidad de cambios entre versiones del núcleo.

En el momento de redactar este texto, existe un conjunto de [kfuncs BPF «centrales»](https://docs.kernel.org/bpf/kfuncs.html#core-kfuncs), que incluye funciones que permiten a los programas eBPF obtener y liberar referencias del núcleo asociadas a tareas (tasks) y grupos de control (cgroups).

En resumen, el tipo de un programa eBPF determina a qué eventos puede adjuntarse y, a su vez, define el tipo de información de contexto que recibe. El tipo de programa también define el conjunto de funciones auxiliares y kfuncs que puede llamar.

A grandes rasgos, los tipos de programa se dividen en dos categorías: tipos de programa de tracing (o de rendimiento (perf)) y tipos de programa relacionados con la red. Veamos algunos ejemplos.

## Tipos relacionados con el tracing

Los programas que se adjuntan a kprobes, tracepoints, tracepoints crudos, sondas fentry/fexit y eventos perf están diseñados para proporcionar a los programas eBPF del núcleo una forma eficiente de informar información de tracing al espacio de usuario. Estos tipos relacionados con el tracing no afectan a cómo responde el núcleo al evento (aunque en el capítulo 9 ya se han producido algunas innovaciones en este aspecto).

Estos programas se denominan a veces programas «relacionados con perf». Por ejemplo, el subcomando **bpftool perf** te permite ver los programas adjuntos a eventos relacionados con perf, como se muestra a continuación:

```bash
$ sudo bpftool perf show
pid 232272 fd 16: prog_id 392 kprobe func __x64_sys_execve offset 0
pid 232272 fd 17: prog_id 394 kprobe func do_execve offset 0
pid 232272 fd 19: prog_id 396 tracepoint sys_enter_execve
pid 232272 fd 20: prog_id 397 raw_tracepoint sched_process_exec
pid 232272 fd 21: prog_id 398 raw_tracepoint sched_process_exec
```

La salida anterior es lo que vi cuando ejecuté el código de ejemplo del fichero _hello.bpf.c_ en el directorio _chapter7_, en el que se adjuntaron distintos tipos de programa a diversos eventos relacionados con **execve()**. En este apartado, voy a hablar de todos estos tipos, que, en resumen, son:

- un kprobe adjunto al punto de entrada de la llamada al sistema **execve()**
- un kprobe adjunto a la función del núcleo **do_execve()**
- un tracepoint situado en el punto de entrada de la llamada al sistema **execve()**
- dos versiones de un tracepoint crudo (raw tracepoint) invocado durante el procesamiento de **execve()**. Como verás en este apartado, una de ellas es la versión compatible con BTF.

Necesitas permisos **CAP_PERFMON** y **CAP_BPF** o **CAP_SYS_ADMIN** para utilizar cualquier tipo de programa eBPF relacionado con el tracing.

### Kprobes y Kretprobes

En el primer capítulo hablé del concepto de kprobes. Prácticamente puedes adjuntar un programa kprobe en cualquier lugar del núcleo. (Excepto en las pocas partes del núcleo donde no se permiten los kprobes por motivos de seguridad. Esas partes figuran en /**sys/kernel/debug/kprobes/blacklist**.) Normalmente, se adjuntan a la entrada de una función con kprobes y a la salida de una función con kretprobes, pero también puedes usar un kprobe para adjuntarte a una instrucción situada en un desplazamiento especificado después del punto de entrada de una función. Si eliges hacerlo (hasta ahora, el único ejemplo que he visto es [la suite de pruebas de cilium/ebpf](https://github.com/cilium/ebpf/blob/365d07f530e5641a7fbeb3d487a692320891f776/link/kprobe_test.go#L56).), tienes que estar seguro de que la versión del núcleo que ejecutas contiene la instrucción a la que quieres adjuntarte y de que está en el lugar que crees. Adjuntarse a los puntos de entrada y salida de funciones del núcleo puede ser relativamente estable, pero una línea de código arbitraria puede modificarse fácilmente entre versiones.

> Nota
>
> En la salida de ejemplo listada por **bpftool perf**, puedes ver que el desplazamiento de ambos kprobes es 0.

Cuando se compila el núcleo, también existe la posibilidad de que el compilador decida insertar (inline) cualquier función del núcleo dada; es decir, el compilador puede insertar el código de la función directamente en el lugar donde se llama a la función en lugar de saltar a su punto de entrada. Si una función se inserta, tu programa eBPF no podrá encontrar un punto de entrada de kprobe al que adjuntarse.

#### Adjuntar kprobes al punto de entrada de una llamada al sistema

El primer programa de ejemplo eBPF de este capítulo se llama **kprobe_sys_execve** y es un kprobe adjunto a la llamada al sistema **execve()**. La función y su definición de sección son las siguientes:

```c
SEC("ksyscall/execve")
int BPF_KPROBE_SYSCALL(kprobe_sys_execve, char *pathname)
```

Esto es lo mismo que viste en el capítulo 5.

Una razón para adjuntarse a una llamada al sistema es que son interfaces estables, que no cambian entre versiones del núcleo (lo mismo ocurre con los tracepoints, de los que hablaremos enseguida). Sin embargo, por razones que detallaré en el capítulo 9, no debes confiar en los kprobes de llamadas al sistema para desarrollar herramientas de seguridad.

#### Adjuntar kprobes a otras funciones del núcleo

Puedes encontrar muchos ejemplos de herramientas basadas en eBPF que usan kprobes adjuntos a llamadas al sistema, pero, como se ha dicho antes, los kprobes también pueden adjuntarse a cualquier función no insertada del núcleo. En _hello.bpf.c_ proporcioné un ejemplo que adjunta un kprobe a la función **do_execve()**, cuya definición es la siguiente:

```c
SEC("kprobe/do_execve")
int BPF_KPROBE(kprobe_do_execve, struct filename *filename)
```

Como **do_execve()** no es una llamada al sistema, este ejemplo presenta algunas diferencias respecto al ejemplo anterior:

- El formato del nombre SEC es el mismo que en la versión anterior adjunta al punto de entrada de la llamada al sistema, pero no es necesario definir la variante específica de la plataforma, porque **do_execve()**, como la mayoría de las funciones del núcleo, es común a todas las plataformas.
- Usé la macro **BPF_KPROBE** en lugar de la macro **BPF_KPROBE_SYSCALL**. El objetivo es exactamente el mismo, solo que esta última procesa los argumentos de la llamada al sistema.
- Todavía hay otra diferencia importante: el argumento de ruta de acceso (pathname) de la llamada al sistema es un puntero a una cadena (char \*), pero en el caso de esta función, el argumento es **filename**, que es un puntero a **struct filename**, la estructura de datos que usa el núcleo.

Puede que te preguntes cómo supe que este parámetro se representa con este tipo. Te lo cuento. La función **do_execve()** del núcleo tiene la siguiente firma:

```c
int do_execve(struct filename *filename,
    const char __user *const __user *__argv,
    const char __user *const __user *__envp)
```

Elegí ignorar los parámetros **\_\_argv** y **\_\_envp** de **do_execve()** y declarar solo el parámetro **filename**, usando el tipo **struct filename \*** para que coincida con la definición de la función del núcleo. Dada la forma en que los parámetros se disponen secuencialmente en memoria, se pueden ignorar los últimos **n** parámetros, pero si quieres usar un parámetro posterior, no puedes ignorar los parámetros anteriores de la lista.

Esta estructura **filename** está definida en el núcleo y muestra que programar en eBPF es una forma de programar en el núcleo: tuve que buscar la definición de **do_execve()** para encontrar sus parámetros, así como la definición de **struct filename**. **filename->name** apunta al nombre del fichero ejecutable que va a ejecutarse. Uso la siguiente línea para obtener ese nombre en el código de ejemplo:

```c
const char *name = BPF_CORE_READ(filename, name);
bpf_probe_read_kernel(&data.command, sizeof(data.command), name);
```

En resumen: el parámetro de contexto de un kprobe de llamada al sistema es una estructura que representa los valores que el espacio de usuario pasa a la llamada al sistema. Mientras que el parámetro de contexto de un kprobe «normal» (que no es de llamada al sistema) también es una estructura, pero representa los parámetros que el código del núcleo que llama pasa a la función llamada, por lo que dicha estructura depende de la definición de la función.

Los kretprobes son muy parecidos a los kprobes, con la diferencia de que se activan cuando una función devuelve y pueden acceder al valor devuelto en lugar de a los parámetros.

Los kprobes y kretprobes son una forma razonable de engancharse a funciones del núcleo, pero si ejecutas un núcleo más reciente, hay una opción más nueva que merece la pena considerar.

### Fentry/Fexit

A partir de la versión 5.5 del núcleo (para procesadores x86; la compatibilidad con _BPF trampoline_ no estaba disponible en procesadores ARM antes de Linux 6.0), se introdujo un mecanismo más eficiente para trazar la entrada y salida de funciones del núcleo y el concepto de _BPF trampoline_. Si usas un núcleo suficientemente reciente, fentry/fexit es ahora el método preferido para trazar la entrada o salida de funciones del núcleo. Puedes escribir el mismo código en un programa de tipo kprobe o fentry.

En _chapter7/hello.bpf.c_ hay un ejemplo de programa fentry llamado **fentry_execve()**. Usé la macro **BPF_PROG** de _libbpf_ para declarar este programa eBPF de kprobe; es otro envoltorio práctico que te permite acceder a parámetros tipados en lugar del puntero de contexto genérico, pero esta versión sirve para los tipos de programa fentry, fexit y tracepoint. La definición es la siguiente:

```c
SEC("fentry/do_execve")
int BPF_PROG(fentry_execve, struct filename *filename)
```

El nombre de la sección le dice a _libbpf_ que se adjunte al gancho fentry al principio de la función del núcleo **do_execve()**. Como en el ejemplo del kprobe, el parámetro de contexto refleja los parámetros pasados a la función del núcleo a la que se adjunta este programa eBPF.

Los puntos de adjunción de fentry y fexit están diseñados para ser más eficientes que los kprobes, pero hay otra ventaja cuando quieres generar un evento al terminar una función: el gancho fexit puede acceder a los parámetros de entrada de la función, cosa que un kretprobe no puede. Puedes ver un ejemplo así en los ejemplos de libbpf-bootstrap. _kprobe.bpf.c_ y _fentry.bpf.c_ son dos ejemplos equivalentes que se enganchan a la función del núcleo **do_unlinkat()**. El programa eBPF adjunto a un kretprobe tiene la siguiente firma:

```c
SEC("kretprobe/do_unlinkat")
int BPF_KRETPROBE(do_unlinkat_exit, long ret)
```

La macro **BPF_KRETPROBE** se expande a un programa kretprobe cuando la función **do_unlinkat()** sale. El programa eBPF solo recibe un parámetro, **ret**, que contiene el valor devuelto por la función **do_unlinkat()**. Compáralo con la versión fexit:

```c
SEC("fexit/do_unlinkat")
int BPF_PROG(do_unlinkat_exit, int dfd, struct filename *name, long ret)
```

En esta versión, el programa no solo puede acceder al valor de retorno **ret**, sino también a los parámetros de entrada de **do_unlinkat()**, es decir, **dfd** y **name**.

### Tracepoints

Los [tracepoints](https://www.kernel.org/doc/html/v6.0/trace/events.html) son posiciones marcadas en el código del núcleo (más adelante hablaremos de los tracepoints de espacio de usuario). No son exclusivos de eBPF; llevan mucho tiempo usándose para generar salida de tracing del núcleo y en herramientas como SystemTap. A diferencia de adjuntarse con kprobes a instrucciones arbitrarias, los tracepoints son estables entre versiones del núcleo (aunque los núcleos más antiguos pueden no tener todo el conjunto de tracepoints añadido en las versiones más recientes).

Puedes ver el conjunto de subsistemas de tracing disponible en tu núcleo consultando _/sys/kernel/tracing/available_events_, como se muestra a continuación:

```bash
$ cat /sys/kernel/tracing/available_events
tls:tls_device_offload_set
tls:tls_device_decrypted
...
syscalls:sys_exit_execveat
syscalls:sys_enter_execveat
syscalls:sys_exit_execve
syscalls:sys_enter_execve
...
```

Mi núcleo de la versión 5.15 define más de 1.400 tracepoints en esta lista. La definición de sección de un programa eBPF de tracepoint debe coincidir con uno de ellos para que _libbpf_ pueda adjuntarlo automáticamente al tracepoint. El formato de la definición es **SEC("tp/tracing subsystem/tracepoint name")**.

Encontrarás un ejemplo que coincide con el tracepoint syscalls:sys_enter_execve en el fichero _chapter7/hello.bpf.c_, que se alcanza cuando el núcleo empieza a procesar la llamada a **execve()**. La definición de sección le dice a _libbpf_ que es un programa de tracepoint y dónde debe adjuntarse, como se muestra a continuación:

```c
SEC("tp/syscalls/sys_enter_execve")
```

¿Qué pasa con el parámetro de contexto del tracepoint? Hablaré de ello enseguida: BTF puede ayudarnos aquí, pero antes consideremos qué se necesita cuando BTF no está disponible. Cada tracepoint tiene un formato que describe los campos que se trazan desde él. Como ejemplo, aquí está el formato del tracepoint en el punto de entrada de la llamada al sistema **execve()**:

```bash
$ cat /sys/kernel/tracing/events/syscalls/sys_enter_execve/format
name: sys_enter_execve
ID: 622
format:
    field:unsigned short common_type; offset:0; size:2; signed:0;
    field:unsigned char common_flags; offset:2; size:1; signed:0;
    field:unsigned char common_preempt_count; offset:3; size:1; signed:0;
    field:int common_pid; offset:4; size:4; signed:1;
    field:int __syscall_nr; offset:8; size:4; signed:1;
    field:const char * filename; offset:16; size:8; signed:0;
    field:const char *const * argv; offset:24; size:8; signed:0;
    field:const char *const * envp; offset:32; size:8; signed:0;
print fmt: "filename: 0x%08lx, argv: 0x%08lx, envp: 0x%08lx",
((unsigned long)(REC->filename)), ((unsigned long)(REC->argv)),
((unsigned long)(REC->envp))
```

Utilicé esta información para definir en _chapter7/hello.bpf.c_ la estructura coincidente llamada **my*syscalls_enter* execve**:

```c
struct my_syscalls_enter_execve {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    long syscall_nr;
    long filename_ptr;
    long argv_ptr;
    long envp_ptr;
};
```

No se permite que los programas eBPF accedan a los cuatro primeros de estos campos. Si intentas acceder a ellos, el programa no pasará la verificación y mostrará el error **invalid bpf_context access**.

El programa eBPF de ejemplo adjunto a este tracepoint puede usar un puntero a este tipo como parámetro de contexto, como se muestra a continuación:

```c
int tp_sys_enter_execve(struct my_syscalls_enter_execve *ctx) {
```

Entonces se puede acceder al contenido de esta estructura. Por ejemplo, puedes obtener el puntero al nombre de fichero como se muestra a continuación:

```c
bpf_probe_read_user_str(&data.command, sizeof(data.command), ctx->filename_ptr);
```

Cuando se usa el tipo de programa tracepoint, la estructura pasada al programa eBPF ya se ha asignado como un conjunto de parámetros crudos. Para obtener un mejor rendimiento, puedes usar el tipo de programa tracepoint crudo (raw tracepoint) eBPF para acceder directamente a esos parámetros crudos. La definición de sección debe empezar por **raw_tp** (o **raw_tracepoint**), no por **tp**. Tienes que convertir los parámetros de **\_\_u64** al tipo que use la estructura del tracepoint (cuando el tracepoint es el punto de entrada de una llamada al sistema, estos parámetros dependen de la arquitectura del chip).

### Tracepoints compatibles con BTF

En el ejemplo anterior, escribí una estructura llamada **my_syscalls_enter_execve** para definir el parámetro de contexto del programa eBPF. Sin embargo, cuando defines una estructura en código eBPF o analizas parámetros crudos, existe el riesgo de que el código no coincida con el núcleo en el que se ejecuta. La buena noticia es que BTF, que viste en el capítulo 5, resuelve este problema.

Con compatibilidad con BTF, en vmlinux.h se definirá una estructura que coincida con la estructura de contexto pasada al programa eBPF de tracepoint. Tu programa eBPF debe usar la definición de sección SEC("tp_btf/tracepoint name"), donde el nombre del tracepoint es uno de los eventos disponibles listados en /sys/kernel/tracing/available_events. El programa de ejemplo en Chapter7/hello.bpf.c es el siguiente:

Con compatibilidad con BTF, en _vmlinux.h_ se definirá una estructura que coincida con la estructura de contexto pasada al programa eBPF de tracepoint. Tu programa eBPF debe usar la definición de sección **SEC("tp_btf/tracepoint name")**, donde el nombre del tracepoint es uno de los eventos disponibles listados en _/sys/kernel/tracing/available_events_. El programa de ejemplo en _chapter7/hello.bpf.c_ es el siguiente:

```c
SEC("tp_btf/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
```

Como ves, el nombre de la estructura coincide con el nombre del tracepoint, con el prefijo **trace*event_raw***.

### Adjuntarse al espacio de usuario

Hasta ahora he mostrado ejemplos de programas eBPF adjuntos a eventos definidos en el código fuente del núcleo. En el código del espacio de usuario también existen puntos de adjunción similares: las uprobes y uretprobes se usan para adjuntarse a la entrada y salida de funciones del espacio de usuario, y los tracepoints definidos estáticamente por el usuario (user statically defined tracepoints, USDTs), para adjuntarse a tracepoints especificados en código de aplicación o en bibliotecas del espacio de usuario. Todos ellos usan el tipo de programa **BPF_PROG_TYPE_KPROBE**.

> Nota
>
> Hay muchos ejemplos públicos de programas adjuntos a eventos del espacio de usuario. Estos son algunos contenidos del proyecto BCC:
>
> - Las herramientas bashreadline y funclatency, adjuntas a uprobes y uretprobes (u(ret)probe)
> - Los ejemplos de USDT en BCC

Si usas _libbpf_, la macro **SEC()** te permite definir los puntos de adjunción automática de estas sondas de espacio de usuario. Puedes encontrar el formato necesario para los nombres de sección en la [documentación de _libbpf_](https://docs.kernel.org/bpf/libbpf/program_types.html). Por ejemplo, para adjuntar una uprobe al principio de la función **SSL_write()** en OpenSSL, puedes definir la sección del programa eBPF como sigue:

```c
SEC("uprobe/usr/lib/aarch64-linux-gnu/libssl.so.3/SSL_write")
```

Hay que tener en cuenta algunas cuestiones al inspeccionar código del espacio de usuario:

- Ten en cuenta que, en este ejemplo, la ruta de la biblioteca compartida depende de la arquitectura, por lo que puede ser necesaria una definición correspondiente específica de la arquitectura.
- A menos que controles la máquina que ejecuta el código, no puedes saber qué bibliotecas del espacio de usuario y aplicaciones estarán instaladas.
- Una aplicación puede haberse compilado como un binario independiente, por lo que no activará ninguna sonda que pudiera adjuntarse en la biblioteca compartida.
- Los contenedores suelen ejecutarse con su propia copia del sistema de ficheros y con su propio conjunto de dependencias instalado en ella. La ruta de la biblioteca compartida que usa un contenedor es distinta de la ruta en el host.
- Tu programa eBPF puede necesitar conocer el lenguaje usado para escribir la aplicación. Por ejemplo, en C, los parámetros de una función suelen pasarse usando registros, pero en Go se pasan usando la pila (hasta la versión 1.17 de Go, que introdujo una nueva convención de llamada basada en registros. Aun así, creo que durante algún tiempo seguirán circulando ejecutables de Go compilados con versiones antiguas.), por lo que la estructura **pt_args**, que guarda la información de los registros, puede no ser muy útil.

Dicho esto, hay muchas herramientas útiles que usan eBPF para inspeccionar aplicaciones del espacio de usuario. Por ejemplo, puedes engancharte a la biblioteca SSL para trazar la versión descifrada de la información cifrada: exploraremos este tema con más detalle en el próximo capítulo. Otro ejemplo es el análisis continuo del rendimiento de aplicaciones con herramientas como Parca.

### LSM

Los programas **BPF_PROG_TYPE_LSM** se adjuntan a la _API de módulos de seguridad de Linux (LSM)_, una interfaz estable del núcleo, creada originalmente para que los módulos del núcleo la usaran para aplicar políticas de seguridad. Como verás en el capítulo 9, donde hablaré de ello con más detalle, las herramientas de seguridad eBPF ahora también pueden usar esta interfaz.

Los programas **BPF_PROG_TYPE_LSM** se adjuntan usando **bpf(BPF_RAW_TRACEPOINT_OPEN)**, y en muchos aspectos se consideran programas de tracing. Una característica interesante de los programas **BPF_PROG_TYPE_LSM** es que el valor de retorno afecta al comportamiento del núcleo. Un valor de retorno distinto de cero indica que la comprobación de seguridad no ha pasado, por lo que el núcleo no continuará ejecutando ninguna operación que se le pidiera completar. Esto difiere notablemente de los tipos de programa relacionados con perf, que ignoran el valor de retorno.

> Nota
>
> La documentación del núcleo Linux cubre los [programas BPF LSM](https://www.kernel.org/doc/html/latest/bpf/prog_lsm.html).

El tipo de programa LSM no es el único que desempeña un papel en materia de seguridad. Muchos de los tipos de programa relacionados con la red que verás en el siguiente apartado pueden usarse para seguridad de red, para permitir o denegar tráfico de red u operaciones relacionadas con la red. En el capítulo 9, también verás más contenido sobre el uso de eBPF con fines de seguridad.

Hasta ahora, en este capítulo has aprendido cómo un conjunto de tipos de programa de tracing del núcleo y del espacio de usuario hace posible la visibilidad de todo el sistema. El siguiente grupo de tipos de programa eBPF que hay que considerar es el formado por los programas que nos permiten engancharnos a la pila de protocolos de red, no solo para poder observar, sino también para influir en cómo trata el envío y la recepción de datos.

## Tipos relacionados con la red

Hay muchos tipos de programa eBPF distintos para procesar mensajes de red cuando pasan por diversos puntos de la pila de protocolos de red. La figura 7-1 muestra dónde se adjuntan algunos tipos de programa de uso común. Todos estos tipos de programa requieren permisos **CAP_NET_ADMIN** y **CAP_BPF** o **CAP_SYS_ADMIN**.

El contexto pasado a este tipo de programas es la información de red relevante, aunque el tipo de estructura depende de los datos que tenga el núcleo en el punto correspondiente de la pila de protocolos de red. En la parte baja de la pila, los datos se guardan en forma de paquetes de red de capa 2, básicamente una serie de bytes que ya han sido enviados o están preparados para ser transmitidos «por el cable». En el nivel superior de la pila, las aplicaciones usan sockets, y el núcleo crea búferes de socket para procesar los datos enviados y recibidos a través de esos sockets.

![](./figure-7-1.jpg)

_Figura 7-1. Tipos de programa BPF que se adjuntan en diversos puntos de la pila de protocolos de red_

> Nota
>
> El modelo de capas de red queda fuera del alcance de este libro, pero se aborda en muchos otros libros, artículos y cursos de formación. Lo traté en el capítulo 10 de [«Seguridad de contenedores»](https://www.oreilly.com/library/view/container-security/9781492056690/) (O'Reilly). En cuanto a este libro, basta saber que la capa 7 abarca los protocolos orientados al uso por aplicaciones, como HTTP, DNS o gRPC; TCP está en la capa 4; IP, en la capa 3; y Ethernet y WiFi, en la capa 2. Una de las funciones de la pila de protocolos de red es convertir mensajes entre estos distintos formatos.

Una de las mayores diferencias entre los tipos de programa relacionados con la red y los tipos de programa relacionados con el tracing mencionados antes en este capítulo es que suelen usarse para personalizar el comportamiento de red. Esto implica dos características principales:

1. Usar el valor de retorno del programa eBPF para decirle al núcleo cómo tratar el paquete de red: puede incluir el procesamiento normal, el descarte o la redirección a un destino distinto
2. Permitir que el programa eBPF modifique el paquete de red, los parámetros de configuración del socket, etc.

El próximo capítulo mostrará ejemplos de cómo aprovechar estas características para construir funcionalidades de red potentes; ahora, echemos primero un vistazo general a los tipos de programa eBPF.

### Sockets

En la parte superior de la pila, un subconjunto de estos tipos de programa relacionados con la red está relacionado con sockets y operaciones sobre sockets:

- **BPF_PROG_TYPE_SOCKET_FILTER** es el primer tipo de programa que se incorporó al núcleo. Por el nombre, puede que ya hayas adivinado que sirve para filtrar sockets, pero lo que no es tan evidente es que esto no significa filtrar datos enviados a una aplicación o procedentes de una aplicación. Sirve para filtrar una *copia* de los datos del socket y enviarla a herramientas de observabilidad (como tcpdump).
- Los sockets son específicos de conexiones de capa 4 (TCP). **BPF_PROG_TYPE_SOCK_OPS** permite a un programa eBPF interceptar diversas operaciones y comportamientos que ocurren en un socket y establecer, para ese socket, parámetros como el valor de tiempo de espera de TCP. Los sockets existen solo en los extremos (puntos finales) de una conexión (nota del traductor: el host final, es decir, los hosts de ambos extremos) y no en ningún middleware intermedio por el que pueda pasar la conexión.
- Los programas **BPF_PROG_TYPE_SK_SKB** se usan junto con un tipo especial de mapa, que puede guardar un conjunto de referencias a sockets, para proporcionar las denominadas [_operaciones de mapa de sockets (sockmap operations)_](https://lwn.net/Articles/731133/): redirigir el tráfico a un destino distinto en la capa de socket.

### Control de tráfico (Traffic Control)

La siguiente capa de la pila de protocolos de red es «TC», es decir, control de tráfico. En el núcleo Linux hay todo un subsistema relacionado con TC; basta con echar un vistazo a la [página de manual del comando tc](https://man7.org/linux/man-pages/man8/tc.8.html) para saber su complejidad y su importancia para la computación; proporciona una profunda flexibilidad y formas de configuración para ejercer un control profundo sobre el procesamiento de paquetes de red.

Puedes adjuntar programas eBPF para proporcionar filtros y clasificadores personalizados para paquetes de red de tráfico de entrada y salida. Este es uno de los componentes del proyecto Cilium, y en el próximo capítulo presentaré algunos ejemplos. Si no puedes esperar, en el [blog de Quentin Monnet](https://qmonnet.github.io/whirl-offload/2020/04/11/tc-bpf-direct-action/) también hay algunos ejemplos excelentes. Esto puede hacerse mediante programación, pero también puedes optar por usar el comando tc para operar este tipo de programas eBPF.

### XDP

En el capítulo 3 presentamos brevemente los programas eBPF XDP (eXpress Data Path). En ese ejemplo, cargué el programa eBPF y lo conecté a la interfaz **eth0** con el siguiente comando:

```bash
bpftool prog load hello.bpf.o /sys/fs/bpf/hello
bpftool net attach xdp id 540 dev eth0
```

Cabe destacar que los programas XDP se adjuntan a una interfaz específica (o interfaz virtual), y es posible que adjuntes programas XDP distintos en interfaces distintas. En el capítulo 8 aprenderás más sobre cómo descargar programas XDP a una tarjeta de red o sobre cómo los ejecuta el controlador de red.

Los programas XDP son otro ejemplo de tipo de programa que puede gestionarse con las herramientas de red de Linux: en este caso, el subcomando link de [la herramienta ip de iproute2](https://man7.org/linux/man-pages/man8/ip.8.html). El comando aproximadamente equivalente para cargar el programa y conectarlo a eth0 es el siguiente:

```bash
$ ip link set dev eth0 xdp obj hello.bpf.o sec xdp
```

Este comando lee el programa eBPF marcado con la sección **xdp** del objeto **hello.bpf.o** y lo adjunta a la interfaz de red **eth0**. Ahora, el comando **ip link show** de esa interfaz incluye parte de la información sobre el programa XDP adjunto a dicha interfaz:

```bash
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 xdpgeneric qdisc fq_codel
state UP mode DEFAULT group default qlen 1000
    link/ether 52:55:55:3a:1b:a2 brd ff:ff:ff:ff:ff:ff
    prog/xdp id 1255 tag 9d0e949f89f1a82c jited
```

Usa **ip link** para eliminar el programa XDP así:

```bash
$ ip link set dev eth0 xdp off
```

En el próximo capítulo verás más contenido sobre los programas XDP y sus aplicaciones.

### Flow Dissector (analizador de flujos)

El analizador de flujos (flow dissector) se usa para extraer detalles de la cabecera de los paquetes en diversos puntos de la pila de protocolos de red. Los programas eBPF de tipo **BPF_PROG_TYPE_FLOW_DISSECTOR** pueden implementar un análisis de paquetes personalizado. El artículo de LWN ofrece una presentación detallada de cómo [escribir un analizador de flujos de red en BPF](https://lwn.net/Articles/764200/).

### Túneles ligeros

La familia de tipos de programa **BPF*PROG_TYPE_LWT*\*** puede usarse para implementar encapsulación de red en un programa eBPF. Estos tipos de programa también pueden operarse con el comando **ip**, pero esta vez se trata del subcomando **route**. En la práctica, estos comandos no se usan mucho.

### Cgroups

Los programas eBPF pueden adjuntarse a cgroups (abreviatura de «control groups»). Los _cgroups_ son un concepto del núcleo Linux que se usa para limitar el conjunto de recursos a los que puede acceder un proceso o grupo de procesos determinado. Los cgroups son uno de los mecanismos que aíslan un contenedor (o un pod de Kubernetes) de otro contenedor. Adjuntar un programa eBPF a un cgroup permite un comportamiento personalizado aplicable solo a los procesos de ese cgroup. Todos los procesos están asociados a un cgroup, incluidos los procesos que no se ejecutan dentro de un contenedor.

Existen varios tipos de programa relacionados con cgroups, y más ganchos a los que pueden adjuntarse. Al menos en el momento de redactar este texto, casi todos están relacionados con la red, aunque también hay un tipo de programa **BPF_CGROUP_SYSCTL** que puede adjuntarse al comando sysctl que afecta a un cgroup determinado.

Por ejemplo, hay algunos tipos de programa relacionados con sockets específicos de cgroups, a saber, **BPF_PROG_TYPE_CGROUP_SOCK** y **BPF_PROG_TYPE_CGROUP_SKB**. Un programa eBPF puede determinar si un cgroup determinado tiene permitido ejecutar la operación de socket o la transferencia de datos solicitadas. Esto es muy útil para aplicar políticas de seguridad de red (lo presentaré en el próximo capítulo). Los programas de socket también pueden engañar al proceso que llama haciéndole creer que se está conectando a una dirección de destino determinada.

### Controladores de infrarrojos (Infrared Controllers)

Los programas de tipo **BPF_PROG_TYPE_LIRC_MODE2** pueden adjuntarse al descriptor de fichero de un dispositivo controlador de infrarrojos para proporcionar la decodificación del protocolo de infrarrojos. En el momento de redactar este texto, este tipo de programa requiere **CAP_NET_ADMIN**, pero creo que esto muestra que dividir los tipos de programa en relacionados con el tracing y relacionados con la red no expresa por completo las distintas aplicaciones que eBPF puede procesar.

## Tipos de adjunción BPF

Los tipos de adjunción proporcionan un control más fino sobre los lugares en los que un programa puede adjuntarse en el sistema. Para ciertos tipos de programa, existe una asociación uno a uno entre los tipos de gancho a los que pueden adjuntarse y el tipo de programa, por lo que el tipo de adjunción está definido implícitamente por el tipo de programa. Por ejemplo, los programas XDP se adjuntan al gancho XDP de la pila de protocolos de red. Para unos pocos tipos de programa, también debe especificarse el tipo de adjunción.

El tipo de adjunción determina qué funciones auxiliares son válidas y, en algunos casos, también limita el acceso a parte de la información de contexto. Antes en este capítulo hubo un ejemplo en el que el verificador dio un error **invalid bpf_context access**.

También puedes ver en la función del núcleo [bpf_prog_load_check_attach](https://elixir.bootlin.com/linux/v5.19.17/C/ident/bpf_prog_load_check_attach) (definida en [bpf/syscall.c](https://elixir.bootlin.com/linux/v5.19.17/source/kernel/bpf/syscall.c#L2284)) qué tipos de programa requieren especificar un tipo de adjunción y qué tipos de adjunción son válidos.

Por ejemplo, a continuación está el código que comprueba el tipo de adjunción del tipo de programa **CGROUP_SOCK**:

```c
case BPF_PROG_TYPE_CGROUP_SOCK:
    switch (expected_attach_type) {
    case BPF_CGROUP_INET_SOCK_CREATE:
    case BPF_CGROUP_INET_SOCK_RELEASE:
    case BPF_CGROUP_INET4_POST_BIND:
    case BPF_CGROUP_INET6_POST_BIND:
        return 0;
    default:
        return -EINVAL;
    }
```

Este tipo de programa puede adjuntarse en varios lugares: al crear el socket, al liberar el socket, o después de completar el enlace (bind) en IPv4 o IPv6.

Otro lugar donde buscar la lista de tipos de adjunción válidos para un programa es la [documentación de libbpf](https://docs.kernel.org/bpf/libbpf/program_types.html), donde también puedes encontrar los nombres de sección que _libbpf_ puede entender para cada programa y tipo de adjunción.

## Resumen

En este capítulo, viste diversos tipos de programa eBPF usados para adjuntarse a distintos puntos de gancho del núcleo. Si quieres escribir código que responda a un evento concreto, tienes que determinar qué tipo de programa es adecuado para engancharse a ese evento. El contexto pasado al programa depende del tipo de programa, y el núcleo también puede responder de forma distinta al valor de retorno del programa según su tipo.

El código de ejemplo de este capítulo se centró principalmente en eventos relacionados con perf (de tracing). En los dos capítulos siguientes verás más detalles sobre los distintos tipos de programa eBPF usados para aplicaciones de red y seguridad.

## Ejercicios

El código de ejemplo de este capítulo incluye programas kprobe, fentry, tracepoint, tracepoint crudo y tracepoint compatible con BTF, todos adjuntos al punto de entrada de la misma llamada al sistema. Como sabes, los programas de tracing eBPF pueden adjuntarse a muchos otros lugares además de a las llamadas al sistema.

1. Ejecuta el código de ejemplo con strace para capturar la llamada al sistema **bpf()**, como se muestra a continuación:

   ```bash
   strace -e bpf -o outfile ./hello
   ```

   Esto registrará la información de cada llamada al sistema **bpf()** en un fichero llamado «outfile». Busca en ese fichero la instrucción **BPF_PROG_LOAD** y observa cómo cambia el campo **prog_type** de los distintos programas. Puedes identificar cada programa por el campo **prog_name** en el tracing y hacerlo coincidir con el código fuente de _chapter7/_
   _hello.bpf.c_.

2. En el código de ejemplo de espacio de usuario de _hello.c_ se cargan todos los objetos de programa definidos en **hello.bpf.o**. Como ejercicio de escritura de código de espacio de usuario con _libbpf_, puedes modificar el código de ejemplo para cargar y adjuntar solo un programa eBPF (elige el que quieras) sin eliminar estos programas de _hello.bpf.c_.

3. Escribe un programa kprobe y/o fentry que se active cuando se llame a otra función del núcleo. Puedes consultar _/proc/kallsyms_ para encontrar las funciones disponibles en tu versión del núcleo.

4. Escribe un programa de tracepoint normal, crudo o compatible con BTF que se adjunte a otro tracepoint del núcleo. Puedes encontrar los tracepoints disponibles en **/sys/kernel/tracing/available_events**.

5. Intenta adjuntar varios programas XDP a una interfaz dada y confirma que ¡no puedes hacerlo! Verás un error como el siguiente:

   ```bash
   libbpf: Kernel error message: XDP program already attached
   Error: interface xdpgeneric attach failed: Device or resource busy
   ```
