# Capítulo 2. «Hola mundo» de eBPF

En el capítulo anterior hablé de la potencia de eBPF, pero si todavía no entiendes concretamente qué significa ejecutar un programa eBPF, tampoco importa. En este capítulo te permitiré conocerlo mejor a través de un sencillo ejemplo de «Hola mundo».

Como descubrirás al leer este libro, existen varias bibliotecas y frameworks diferentes para escribir aplicaciones eBPF. Como calentamiento, te mostraré el método que, desde el punto de vista de la programación, puede resultar más fácil de entender: usar el [framework Python de BCC](https://github.com/iovisor/bcc). Esto ofrece una forma muy sencilla de escribir programas eBPF básicos. Por los motivos que explicaré en el capítulo 5, para aplicaciones de producción destinadas a distribuirse a otros usuarios no es necesariamente el método que recomiendo, pero es fantástico para principiantes.

Como descubrirás al leer este libro, existen varias bibliotecas y frameworks diferentes para escribir aplicaciones eBPF. Como calentamiento, te mostraré el método más sencillo de abordar desde el punto de vista de la programación: el [framework Python de BCC](https://github.com/iovisor/bcc). Esto ofrece una forma muy sencilla de escribir programas eBPF básicos. Por los motivos que explicaré en el capítulo 5, para aplicaciones de producción destinadas a distribuirse a otros usuarios no es necesariamente el método que recomiendo, pero es muy adecuado para empezar.

> [!NOTE]
>
> Si quieres probar este código por tu cuenta, puedes encontrarlo en el directorio chapter2 en [https://github.com/lizrice/learning-ebpf](https://github.com/lizrice/learning-ebpf).
>
> Puedes encontrar el proyecto BCC en [https://github.com/iovisor/bcc](https://github.com/iovisor/bcc) y las instrucciones para instalar BCC en [https://github.com/iovisor/bcc/blob/master/INSTALL.md](https://github.com/iovisor/bcc/blob/master/INSTALL.md).

## El «Hola mundo» de BCC

A continuación tienes todo el código fuente de _hello.py_, una aplicación eBPF de «Hola mundo» escrita con la biblioteca Python de BCC[^1]:

```python
#!/usr/bin/python3
from bcc import BPF

program = r"""
int hello(void *ctx) {
    bpf_trace_printk("Hello World!");
    return 0;
}
"""

b = BPF(text=program)
syscall = b.get_syscall_fnname("execve")
b.attach_kprobe(event=syscall, fn_name="hello")

b.trace_print()
```

Este código consta de dos partes: el programa eBPF que se ejecutará en el núcleo y algo de código en espacio de usuario que cargará el programa eBPF en el núcleo y leerá la información de trazado que genere. Como se muestra en la Figura 2-1, _hello.py_ es la parte en espacio de usuario de la aplicación, mientras que `hello()` es el programa eBPF que se ejecuta en el núcleo.

![Figura 2-1. Los componentes en espacio de usuario y en el núcleo de «Hola mundo»](figure-2-1.jpg)

_Figura 2-1. Los componentes en espacio de usuario y en el núcleo de «Hola mundo»_

Profundicemos en cada línea del código fuente para entenderlo mejor.

La primera línea indica que se trata de código Python, y el programa que puede ejecutarlo es el intérprete de Python (_/usr/bin/python_).

El propio programa eBPF está escrito en lenguaje C, concretamente así:

```c
int hello(void *ctx) {
    bpf_trace_printk("Hello World!");
    return 0;
}
```

Lo único que hace este programa eBPF es escribir un mensaje usando una función auxiliar `bpf_trace_printk()`. Las funciones auxiliares son otra característica distintiva que distingue a la BPF «extendida (extended)» de su antecesora «clásica (classic)». Son un conjunto de funciones que los programas eBPF pueden llamar para interactuar con el sistema; hablaré más de ellas en el capítulo 5. Por ahora puedes considerar que simplemente imprimen una línea de texto.

Todo el programa eBPF está definido en el código Python como una cadena llamada program. Primero hay que compilar ese programa en C para poder ejecutarlo, pero BCC se encarga de ello por ti. (En el próximo capítulo verás cómo compilar un programa eBPF tú mismo). Todo lo que tienes que hacer es pasar esta cadena como argumento al crear el objeto BPF, como en la línea siguiente:

Todo el programa eBPF está definido en el código Python como una cadena llamada `program`. Ese programa en C necesita compilarse antes de ejecutarse, pero BCC se encarga de ello por ti. (En el próximo capítulo verás cómo compilar un programa eBPF tú mismo). Todo lo que tienes que hacer es pasar esta cadena como argumento al crear el objeto BPF, como se muestra a continuación:

```python
b = BPF(text=program)
```

El programa eBPF necesita adjuntarse a un evento; en este ejemplo he elegido adjuntarlo a la llamada al sistema `execve`, que es la llamada al sistema utilizada para ejecutar programas. Cada vez que se inicia un programa nuevo en este ordenador, se llama a `execve()` y ello dispara el programa eBPF. Aunque el nombre «execve()» es la interfaz estándar en Linux, el nombre de la función del núcleo que lo implementa depende de la arquitectura del chip, pero BCC ofrece una forma cómoda de encontrar el nombre de la función en el ordenador que estamos ejecutando:

```python
syscall = b.get_syscall_fnname("execve")
```

Ahora `syscall` representa el nombre de la función del núcleo a la que voy a adjuntar usando `kprobe` (el concepto de `kprobe` ya se introdujo en el capítulo 1)[^2]. Puedes adjuntar la función `hello` a ese evento así:

```python
b.attach_kprobe(event=syscall, fn_name="hello")
```

En este momento el programa eBPF está cargado en el núcleo y adjuntado a un evento, así que cada vez que se inicie un nuevo ejecutable en el ordenador, ese programa se disparará. Lo único que queda por hacer en el código Python es leer la información de trazado que produce el núcleo y mostrarla en pantalla:

```python
b.trace_print()
```

Esta función `trace_print()` permanecerá en un bucle infinito (hasta que detengas el programa, por ejemplo con **`Ctrl+C`**), mostrando toda la información de trazado.

La Figura 2-2 ilustra este código. El programa Python compila el código en C, lo carga en el núcleo y lo adjunta a un kprobe en la llamada al sistema execve. Cada vez que se llame a `execve()` en este ordenador (virtual), se disparará el programa eBPF `hello()`, que escribirá una línea de trazado en un fichero pseudo especial. (Más adelante en este capítulo te hablaré de la ubicación de ese fichero pseudo). El programa Python lee los mensajes de trazado desde el fichero pseudo y los muestra al usuario.

![Figura 2-2. El funcionamiento de «Hola mundo»](figure-2-2.jpg)

_Figura 2-2. El funcionamiento de «Hola mundo»_

## Ejecutar «Hola mundo»

Ejecuta este programa y, según lo que ocurra en el ordenador (virtual) que uses, puede que veas inmediatamente la información de trazado generada, porque otros procesos quizá estén ejecutando programas con la llamada al sistema `execve`[^3]. Si no ves ninguna salida, abre una segunda terminal y ejecuta cualquier comando que te guste[^4], y verás la información de trazado correspondiente generada por «Hola mundo»:

```bash
$ hello.py
b' bash-5412 [001] .... 90432.904952: 0: bpf_trace_printk: Hello World'
```

> [!NOTE]
>
> Como eBPF es muy potente, se necesitan permisos especiales para usarlo. Los permisos se asignan automáticamente al usuario root, así que la forma más sencilla es ejecutar programas eBPF como root, o usar el comando `sudo`. Para mayor claridad, los comandos de ejemplo en este libro no incluirán `sudo`, pero si te encuentras con un error «Operation not permitted», lo primero que debes comprobar es si estás intentando ejecutar el programa eBPF como un usuario sin privilegios.
>
> `CAP_BPF` se introdujo en la versión 5.8 del núcleo y concede permisos suficientes para realizar algunas operaciones eBPF (como crear ciertos tipos de mapas). Sin embargo, puede que también necesites permisos adicionales:
>
> - Cargar programas de trazado requiere `CAP_PERFMON` y `CAP_BPF`.
> - Cargar programas de red requiere `CAP_NET_ADMIN` y `CAP_BPF`.
>
> Consulta el artículo de blog de Milan Landaverde [«Introducción a CAP_BPF (Introduction to CAP_BPF)»](https://mdaverde.com/posts/cap-bpf/) para más información al respecto.

Una vez que el programa eBPF _hello_ está cargado y adjuntado a un evento, puede ser disparado por eventos generados por procesos ya existentes. Esto debería consolidar aún más varios puntos que aprendiste en el capítulo 1:

- Los programas eBPF pueden utilizarse para cambiar dinámicamente el comportamiento del sistema. No es necesario reiniciar el ordenador ni reiniciar procesos existentes. El código eBPF surte efecto en cuanto se adjunta a un evento.
- No es necesario cambiar otras aplicaciones para hacerlas visibles a eBPF. Accedas al ordenador desde la terminal que accedas, si ejecutas un ejecutable en ella, utilizará la llamada al sistema `execve()`, y si adjuntas el programa _hello_ a esa llamada al sistema, se disparará para generar salida de trazado. Del mismo modo, si tienes un script que ejecuta un ejecutable, también disparará el programa eBPF _hello_. No necesitas cambiar la shell de la terminal, el script ni el ejecutable en ejecución.

La salida de trazado no solo muestra la cadena `"Hello World"`, sino también algo de información de contexto adicional sobre el evento que disparó la ejecución del programa eBPF _hello_. En la salida de ejemplo mostrada al principio de esta sección, el ID de proceso que ejecutaba la llamada al sistema `execve` es 5412 y estaba ejecutando el comando `bash`. En cuanto al mensaje de trazado, esta información de contexto se añade como parte de la infraestructura de trazado del núcleo (lo cual no es específico de eBPF), pero, como verás más adelante en este capítulo, esa información de contexto también puede recuperarse en un programa eBPF.

Puede que te preguntes cómo sabe el código Python de dónde leer la salida de trazado. La respuesta no es complicada: la función auxiliar `bpf_trace_printk()` en el núcleo siempre envía la salida a la misma ubicación predefinida de fichero pseudo: _/sys/kernel/debug/tracing/trace_pipe_. Puedes confirmarlo viendo su contenido con `cat`; necesitas permisos de root para acceder a él.

Para un sencillo ejemplo de «Hola mundo» o con fines básicos de depuración, una única ubicación de canal de trazado (trace pipe) es aceptable, pero también muy limitada. El formato de salida apenas tiene flexibilidad y solo admite salida de cadenas, por lo que no es especialmente útil para pasar información estructurada. Quizá lo más importante sea que en todo el ordenador (virtual) solo hay una ubicación así. Si se ejecutan varios programas eBPF a la vez, todos escribirán la salida de trazado en el mismo canal de trazado, lo que puede resultar muy confuso para el operador.

Hay una mejor manera de obtener información de los programas eBPF: usar mapas eBPF (eBPF maps).

## Mapas BPF (eBPF Maps)

Un *mapa (map)* es una estructura de datos a la que se puede acceder desde un programa eBPF y desde el espacio de usuario. Los mapas son una característica importante que distingue a la BPF extendida de su antecesora clásica. (Puede que pienses que esto significa que normalmente se los denomina «mapas eBPF (eBPF maps)». Pero en realidad verás a menudo «mapas BPF (BPF maps)». Normalmente, ambos términos se pueden usar indistintamente).

Los mapas pueden utilizarse para compartir datos entre varios programas eBPF, o para comunicar la aplicación en espacio de usuario con el código eBPF que se ejecuta en el núcleo. Los usos típicos incluyen:

- El espacio de usuario escribe información de configuración para que el programa eBPF la recupere
- Un programa eBPF almacena estado para que lo recupere otro programa eBPF (o la misma ejecución del programa en el futuro)
- Un programa eBPF escribe resultados o métricas en un mapa para que los recupere una aplicación en espacio de usuario y muestre los resultados

En el [fichero _uapi/linux/bpf.h_](https://elixir.bootlin.com/linux/v5.15.86/source/include/uapi/linux/bpf.h#L878) de Linux se definen varios tipos de mapas BPF, y también hay información sobre ellos en la [documentación del núcleo](https://docs.kernel.org/bpf/maps.html). En general, todos son almacenes de clave-valor; en este capítulo verás ejemplos de mapas como tablas hash (hash tables), perf y búferes circulares (ring buffers), matrices de programas eBPF (arrays of eBPF programs), etc.

Algunos tipos de mapas se definen como matrices, cuyo tipo de clave es siempre un índice de 4 bytes; otros mapas son tablas hash, que pueden usar cualquier tipo de datos como clave.

Algunos tipos de mapas están optimizados para tipos concretos de operaciones, como [colas FIFO](https://docs.kernel.org/bpf/map_queue_stack.html), [pilas LIFO](https://docs.kernel.org/bpf/map_queue_stack.html), [almacenamiento de datos de uso menos reciente](https://docs.kernel.org/bpf/map_hash.html), [coincidencia por prefijo más largo](https://docs.kernel.org/next/bpf/map_lpm_trie.html) y [filtros de Bloom](https://docs.kernel.org/bpf/map_bloom_filter.html) (una estructura de datos probabilística diseñada para proporcionar una comprobación de existencia de elementos extremadamente rápida).

Algunos tipos de mapas eBPF guardan información sobre objetos de tipos concretos. Por ejemplo, [sockmaps](https://lwn.net/Articles/731133/) y [devmaps](https://docs.kernel.org/bpf/map_devmap.html) guardan información sobre sockets y dispositivos de red, y los programas eBPF relacionados con la red los usan para redirigir el tráfico. El mapa de matriz de programas (program array map) almacena un conjunto de programas eBPF indexados (como verás más adelante en este capítulo), que se utiliza para implementar las llamadas finales (tail calls), en las que un programa puede llamar a otro programa. Incluso hay un [tipo map-of-maps](https://docs.kernel.org/bpf/map_of_maps.html), que permite almacenar información sobre mapas.

Algunos tipos de mapas tienen variantes per-CPU, es decir, cada núcleo de CPU tiene su propia versión de ese mapa, y el núcleo usa bloques de memoria diferentes para almacenarlos. Esto puede hacerte preocuparte por los problemas de concurrencia de los mapas *no* per-CPU, es decir, que varios núcleos de CPU puedan acceder al mismo mapa a la vez. El soporte de bloqueos giratorios (spin lock) para (algunos) mapas se añadió en la versión 5.1 del núcleo, y volveremos a este tema en el capítulo 5.

El siguiente ejemplo (el fichero _chapter2/hello-map.py_ en el [repositorio de GitHub](https://github.com/lizrice/learning-ebpf)) muestra algunas operaciones básicas que usan un mapa de tabla hash (hash table map). También demuestra algunas abstracciones cómodas que proporciona BCC y que hacen que el uso de mapas sea muy fácil.

### Mapa de tabla hash (Hash Table Map)

Como en el ejemplo anterior de este capítulo, este programa eBPF se adjuntará a un kprobe en el punto de entrada de la llamada al sistema `execve`. Rellenará la tabla hash con pares clave-valor, donde la clave es el ID de usuario y el valor es el número de veces que los procesos ejecutados con ese ID de usuario han llamado a `execve`. En la práctica, este ejemplo mostrará cuántas veces los distintos usuarios han ejecutado programas.

Primero veamos el código en C del propio programa eBPF:

```c
BPF_HASH(counter_table);  // 1

int hello(void *ctx) {
    u64 uid;
    u64 counter = 0;
    u64 *p;

    uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;  // 2
    p = counter_table.lookup(&uid);  // 3
    if (p != 0) {  // 4
        counter = *p;
    }
    counter++;  // 5
    counter_table.update(&uid, &counter);  // 6
    return 0;
}
```

1. `BPF_HASH()` es una macro de BCC que se utiliza para definir un mapa de tabla hash.
2. `bpf_get_current_uid_gid()` es una función auxiliar que se utiliza para obtener el ID de usuario del proceso que disparó este evento kprobe. El ID de usuario se guarda en los 32 bits bajos del valor de 64 bits devuelto. (Los 32 bits altos guardan el ID de grupo, pero aquí esa parte se enmascara).
3. Busca en la tabla hash la entrada de clave que coincide con el ID de usuario. Devuelve un puntero al valor correspondiente en la tabla hash.
4. Si ese ID de usuario tiene una entrada, establece la variable `counter` con el valor actual en la tabla hash (al que apunta `p`). Si no hay entrada para ese ID de usuario en la tabla hash, el puntero será `0` y el valor de `counter` seguirá siendo `0`.
5. Sea cual sea el valor actual de `counter`, este se incrementa en uno.
6. Actualiza la tabla hash con el nuevo valor de `counter` para ese ID de usuario.

Fíjate bien en las líneas de código que acceden a la tabla hash:

```c
p = counter_table.lookup(&uid);
```

y las que siguen:

```c
counter_table.update(&uid, &counter);
```

Si estás pensando «¡esto no es código C estándar!», pues sí, tienes toda la razón. El lenguaje C no admite definir métodos así sobre una estructura[^5]. Es un buen ejemplo de que la versión en C de BCC es en realidad una especie de lenguaje parecido a C, y BCC lo reescribe antes de enviar el código al compilador. BCC proporciona algunos atajos y macros cómodos que lo convierten en código C «estándar».

Como en el ejemplo anterior, el código en C se define como una cadena llamada `program`. Ese programa se compila, se carga en el núcleo y se adjunta al kprobe de `execve`, exactamente igual que en el ejemplo anterior de «Hola mundo»:

```python
b = BPF(text=program)
syscall = b.get_syscall_fnname("execve")
b.attach_kprobe(event=syscall, fn_name="hello")
```

Esta vez, en el lado de Python hay que hacer más trabajo para leer la información de la tabla hash:

```python
while True:  # 1
    sleep(2)
    s = ""
    for k,v in b["counter_table"].items():  # 2
        s += f"ID {k.value}: {v.value}\t"
    print(s)
```

1. Este código se ejecutará en un bucle infinito, mirando la salida y mostrándola cada dos segundos.
2. BCC crea automáticamente un objeto Python para representar la tabla hash. El código itera sobre todos los valores y los imprime en pantalla.

Cuando ejecutes este ejemplo necesitarás una segunda ventana de terminal, en la que podrás ejecutar algunos comandos. Esta es una salida de ejemplo que obtuve, anotada a la derecha con los comandos que ejecuté en otra terminal:

Cuando ejecutes este ejemplo necesitarás una segunda ventana de terminal para ejecutar algunos comandos. Aquí tienes una salida de ejemplo que obtuve, con los comandos que ejecuté en otra terminal anotados a la derecha:

```bash
Terminal 1                  Terminal 2
$ ./hello-map.py
                            [blank line(s) until I run something]
ID 501: 1                   ls
ID 501: 1
ID 501: 2                   ls
ID 501: 3   ID 0: 1         sudo ls
ID 501: 4   ID 0: 1         ls
ID 501: 4   ID 0: 1
ID 501: 5   ID 0: 2         sudo ls
```

Este ejemplo genera una línea de salida cada dos segundos, ocurra algo o no. Al final de esa salida, la tabla hash contiene dos entradas:

- `key=501, value=5`
- `key=0, value=2`

En la segunda terminal, mi ID de usuario es 501. Cuando ejecuto el comando `ls`, el contador de `execve` de ese ID de usuario aumenta. Cuando ejecuto `sudo ls`, ello provoca dos llamadas a `execve`: una es `sudo` ejecutado con el ID de usuario 501; la otra es `ls` ejecutado con el ID de usuario 0 de root.

En este ejemplo utilicé una tabla hash para pasar datos desde el programa eBPF al espacio de usuario. (También podría usar un mapa de tipo matriz, porque la clave es entera; pero la tabla hash te permite usar cualquier tipo como clave). La tabla hash es muy cómoda cuando los datos existen de forma natural como pares clave-valor, pero el código en espacio de usuario debe consultar la tabla periódicamente para obtener los datos. El núcleo de Linux ya admite el [subsistema perf](https://perf.wiki.kernel.org/index.php/Main_Page), utilizado para enviar datos desde el núcleo al espacio de usuario, y eBPF también incluye soporte para búferes de eventos perf (perf buffers) y su sucesor, los búferes circulares BPF (BPF ring buffers). Veámoslo.

### Mapas Perf y de búfer circular (Ring Buffer Maps)

En esta sección describiré un ejemplo de «Hola mundo» algo más complejo que usa la funcionalidad `BPF_PERF_OUTPUT` de BCC para escribir datos en un mapa de búfer circular perf (perf ring buffer map) (búfer de eventos perf).

> [!NOTE]
>
> Si usas un núcleo de versión 5.8 o posterior, ahora normalmente se recomienda más usar la nueva construcción de los «búferes circulares BPF (BPF ring buffers)» en lugar de los búferes perf BPF (BPF perf buffers). Andrii Nakryiko habla de las diferencias entre ambos en su artículo de blog sobre los [búferes circulares BPF (BPF ring buffers)](https://nakryiko.com/posts/bpf-ringbuf/). En el capítulo 4 verás un ejemplo del `BPF_RINGBUF_OUTPUT` de BCC.

<div style="border: 1px solid #ccc; padding: 10px;">
<div style="text-align: center; margin-bottom: 10px;"><b>Búferes circulares</b></div>
	<p>Los búferes circulares no son exclusivos de eBPF, pero te lo explicaré por si no los conocías antes. Puedes imaginarte un búfer circular como un fragmento de memoria organizado lógicamente en forma de anillo, con punteros independientes de «escritura» y «lectura». Los datos de longitud arbitraria se escriben en la posición del puntero de escritura, y la información de la longitud de los datos va incluida en la cabecera de esos datos. El puntero de escritura se desplaza hasta el final de esos datos, listo para la próxima operación de escritura.</p>
    <p>Del mismo modo, en la operación de lectura los datos se leen desde la posición del puntero de lectura, usando la cabecera para determinar cuánto se debe leer. El puntero de lectura avanza en la misma dirección que el puntero de escritura, señalando el siguiente fragmento de datos disponible. Como se muestra en la Figura 2-3, se muestra un búfer circular con tres elementos legibles de longitudes diferentes.</p>
    <p>Si el puntero de lectura alcanza al puntero de escritura, significa que no hay datos que leer. Si una operación de escritura haría que el puntero de escritura adelantara al puntero de lectura, los datos no se escribirán y el <i>contador de descartes (drop counter)</i> aumentará. La operación de lectura incluye el contador de descartes para indicar si se han perdido datos desde la última lectura correcta.</p>
    <p>Si las operaciones de lectura y escritura se realizan siempre a la misma velocidad constante y siempre contienen la misma cantidad de datos, en teoría podrías usar un búfer circular que quepa exactamente para esos datos. En la mayoría de las aplicaciones, el tiempo entre lecturas, escrituras o ambas variará, por lo que habrá que ajustar el tamaño del búfer para adaptarse a esas variaciones.</p>
    <p>
        <img src="figure-2-3.jpg" alt="Ilustración del búfer circular">
        <div style="text-align: center; "><i>Figura 2-3. Un búfer circular</i></div>
    </p>
</div>

Puedes encontrar el código fuente de este ejemplo en `chapter2/hello-buffer.py` en el [repositorio de GitHub](http://github.com/lizrice/learning-ebpf) de Learning eBPF. Como el primer ejemplo de «Hola mundo» mostrado al principio de este capítulo, esta versión escribe la cadena «Hello World» en pantalla cada vez que se usa la llamada al sistema `execve()`. También busca el ID de proceso y el nombre de comando de cada llamada a execve(), para que puedas obtener una salida similar a la del primer ejemplo. Esto me dio la oportunidad de mostrar varias funciones auxiliares BPF.

Puedes encontrar el código fuente de este ejemplo en el _chapter2/hello-buffer.py_ en el [repositorio de GitHub](https://github.com/lizrice/learning-ebpf) de Learning eBPF. Como el primer ejemplo de «Hola mundo» visto al principio de este capítulo, esta versión escribirá la cadena "Hello World" en pantalla cada vez que se use la llamada al sistema `execve()`. Además, también buscará el ID de proceso y el nombre de comando de cada llamada a `execve()`, para que puedas obtener una salida similar a la del primer ejemplo. Esto me dio la oportunidad de mostrar más funciones auxiliares BPF.

Este es el programa eBPF que se cargará en el núcleo:

```c
BPF_PERF_OUTPUT(output);  // 1
struct data_t {  // 2
   int pid;
   int uid;
   char command[16];
   char message[12];
};

int hello(void *ctx) {
   struct data_t data = {};  // 3
   char message[12] = "Hello World";

   data.pid = bpf_get_current_pid_tgid() >> 32;  // 4
   data.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;  // 5

   bpf_get_current_comm(&data.command, sizeof(data.command));  // 6
   bpf_probe_read_kernel(&data.message, sizeof(data.message), message);  // 7
   output.perf_submit(ctx, &data, sizeof(data));  // 8

   return 0;
}
```

1. BCC define la macro `BPF_PERF_OUTPUT`, que se utiliza para crear el mapa que se usará para pasar mensajes desde el núcleo al espacio de usuario. Llamé a este mapa `output`.
2. Cada vez que se ejecuta `hello()`, el código escribe los datos de una estructura. Aquí tienes la definición de esa estructura, que incluye el ID de proceso, el nombre del comando en ejecución y un mensaje de texto.
3. `data` es una variable local que guarda la estructura de datos que se va a enviar, mientras que `message` guarda la cadena `"Hello World"`.
4. `bpf_get_current_pid_tgid()` es una función auxiliar que se utiliza para obtener el ID de proceso que disparó la ejecución de este programa eBPF. Devuelve un valor de 64 bits en el que el ID de proceso está en los 32 bits altos[^6].
5. `bpf_get_current_uid_gid()` es la función auxiliar que viste en el ejemplo anterior para obtener el ID de usuario.
6. Del mismo modo, `bpf_get_current_comm()` es una función auxiliar que se utiliza para obtener el nombre del ejecutable (o «comando») en ejecución en el proceso que ejecuta la llamada al sistema `execve`. Es una cadena y, en el lenguaje C, no puedes simplemente usar `=` para asignar una cadena. Debes pasar la dirección `&data.command` del campo en el que se escribirá la cadena como argumento a la función auxiliar.
7. En este ejemplo, el mensaje de cada ejecución es `"Hello World"`. `bpf_probe_read_kernel()` lo copia a la posición correcta en la estructura de datos.
8. En este punto, la estructura de datos ya se ha rellenado con el ID de proceso, el nombre del comando y el mensaje. Llamar a `output.perf_submit()` introduce esos datos en el mapa.

Como en el primer ejemplo de «Hola mundo», este programa en C se asigna a una cadena llamada program en el código Python. A continuación tienes el resto del código Python:

```python
b = BPF(text=program)  # 1
syscall = b.get_syscall_fnname("execve")
b.attach_kprobe(event=syscall, fn_name="hello")

def print_event(cpu, data, size):  # 2
   data = b["output"].event(data)
   print(f"{data.pid} {data.uid} {data.command.decode()} {data.message.decode()}")

b["output"].open_perf_buffer(print_event)  # 3
while True:  # 4
   b.perf_buffer_poll()
```

1. Compila el código en C, lo carga en el núcleo y lo adjunta al evento `syscall`, igual que la versión de «Hola mundo» vista antes.
2. `print_event` es una función de devolución de llamada que imprimirá una línea de datos en pantalla. BCC hace parte del trabajo pesado para que puedas referenciar el mapa simplemente con `b["output"]` y usar `b["output"].event()` para obtener datos de él.
3. `b["output"].open_perf_buffer()` abre el búfer circular perf (búfer de eventos perf). Esta función toma `print_event` como argumento para definir la devolución de llamada que se usará cuando haya datos disponibles para leer en el búfer.
4. Ahora el programa permanecerá en un bucle infinito[^7], consultando el búfer circular perf. Si hay datos disponibles, se llamará a `print_event`.

Al ejecutar este código obtendremos una salida similar a la del «Hola mundo» original:

```bash
$ sudo ./hello-buffer.py
11654 node Hello World
11655 sh Hello World
...
```

Como antes, puede que necesites abrir una segunda terminal conectada al mismo ordenador (virtual) y ejecutar algunos comandos para disparar la salida.

La mayor diferencia respecto al ejemplo original de «Hola mundo» es que ya no usa un canal de trazado central (central trace pipe), sino que pasa los datos a través de un mapa de búfer circular llamado `output`, creado por este programa para su propio uso, como se muestra en la Figura 2-4.

![Texto alternativo](figure-2-4.jpg)

_Figura 2-4. Uso de un búfer circular perf para pasar datos desde el núcleo al espacio de usuario_

Puedes usar `cat /sys/kernel/debug/tracing/trace_pipe` para verificar que la información no se pasa al canal de trazado (trace pipe).

Además de mostrar el uso del mapa de búfer circular, este ejemplo también muestra algunas funciones auxiliares eBPF para recuperar la información de contexto del evento que disparó la ejecución del programa eBPF. Aquí ya has visto las funciones auxiliares que obtienen el ID de usuario, el ID de proceso y el nombre del comando actual. Como se describe en el capítulo 7, el tipo de programa y el tipo de evento que lo dispara determinan el conjunto de información de contexto disponible y el conjunto de funciones auxiliares válidas que pueden usarse para recuperar información.

La disponibilidad de información de contexto hace que el código eBPF sea extremadamente valioso en observabilidad. Cada vez que ocurre un evento, un programa eBPF no solo puede informar del hecho de que el evento ha ocurrido, sino también de la información relacionada que disparó el evento. Como toda esta información puede recopilarse dentro del núcleo sin un cambio de contexto sincronizado al espacio de usuario, el rendimiento también es muy alto.

En este libro verás más ejemplos de uso de funciones auxiliares eBPF para recopilar otros datos de contexto, así como ejemplos de programas eBPF que cambian los datos de contexto e incluso impiden que ocurran eventos.

### Llamadas a funciones

Ya has visto que los programas eBPF pueden llamar a funciones auxiliares proporcionadas por el núcleo, pero ¿y si quieres dividir el código que escribes en varias funciones? En el desarrollo de software, suele considerarse una buena práctica[^8] extraer el código común a una función y luego llamarla desde varios sitios, en lugar de repetir las mismas líneas de código una y otra vez. Pero al principio los programas eBPF no permitían llamar a otras funciones además de las funciones auxiliares. Para resolver este problema, los programadores solían indicar al compilador que «siempre incorpore en línea (always inline)» sus funciones, como se muestra a continuación:

```c
static __always_inline void my_function(void *ctx, int val)
```

Normalmente, una función en el código fuente hace que el compilador emita una instrucción de salto, que hace que la ejecución salte al conjunto de instrucciones que componen la función llamada (y luego vuelva cuando esa función termine). Puedes ver un esquema de esta situación en el lado izquierdo de la Figura 2-5. El lado derecho muestra la situación cuando la función está incorporada en línea: no hay instrucción de salto; en su lugar, dentro de la función que llama se incluye directamente una copia de las instrucciones de la función.

![Texto alternativo](figure-2-5.jpg)

_Figura 2-5. Disposición de instrucciones de funciones no incorporadas en línea e incorporadas en línea_

Si una función se llama desde varios sitios, en el ejecutable compilado habrá varias copias de las instrucciones de esa función. (A veces el compilador puede elegir incorporar en línea una función para optimizarla, y por eso puede que no puedas adjuntar un kprobe a algunas funciones del núcleo. Volveré a tratar este tema en el capítulo 7).

Si la función se llama desde varios sitios, esto provocará que el ejecutable compilado incluya varias copias de las instrucciones de esa función. (A veces el compilador puede elegir incorporar en línea una función con fines de optimización. Por eso puede que no puedas adjuntar un kprobe a algunas funciones del núcleo. En el capítulo 7 volveré a mencionar esto).

A partir del núcleo de Linux 4.16 y LLVM 6.0, se levantó la restricción de tener que incorporar las funciones en línea, de modo que los programadores eBPF pueden escribir llamadas a funciones de forma más natural. Sin embargo, esta característica, llamada «llamadas de función BPF a BPF (BPF to BPF function calls)» o «subprogramas BPF», actualmente no es compatible con el framework BCC, así que la revisaremos en el próximo capítulo. (Por supuesto, si la función está incorporada en línea, puedes seguir usándola en BCC).

A partir del núcleo de Linux 4.16 y LLVM 6.0, se levantó la restricción de exigir que las funciones se incorporen en línea, por lo que los programadores eBPF pueden escribir llamadas a funciones de forma más natural. Sin embargo, actualmente el framework BCC no admite la característica de «llamadas de función de BPF a BPF (BPF to BPF function calls)» o «subprogramas BPF (BPF subprograms)», así que volveremos a hablar de ella en el próximo capítulo. (Por supuesto, si la función está incorporada en línea, todavía puedes seguir usándolas en BCC).

En eBPF hay otro mecanismo para dividir funcionalidades complejas en partes más pequeñas: las llamadas finales (tail calls).

### Llamadas finales (Tail Calls)

Como se describe en [ebpf.io](https://ebpf.io/what-is-ebpf/#tail--function-calls), «las llamadas finales pueden llamar y ejecutar otro programa eBPF, y reemplazar el contexto de ejecución, de forma similar a como la llamada al sistema `execve()` actúa sobre un proceso normal». En otras palabras, tras completarse una llamada final, la ejecución no vuelve a quien llama.

> [!NOTE]
>
> Las [llamadas finales](https://www.baeldung.com/cs/tail-vs-non-tail-recursion) no se limitan en absoluto a la programación eBPF. La motivación general de las llamadas finales es evitar ir aumentando los marcos de pila una y otra vez al llamar recursivamente a una función, lo que finalmente puede provocar un error de desbordamiento de pila. Si puedes organizar el código para que llame recursivamente a la función al final, el marco de pila asociado a la función que llama en realidad ya no sirve para nada. (Nota del traductor: si se llama a la función recursiva en la última instrucción de una función, el marco de pila de la función actual ya no sirve de nada, la información ya se ha pasado a la nueva función). Las llamadas finales permiten llamar a una serie de funciones sin aumentar la pila. Esto es especialmente útil en eBPF, porque [la pila está limitada a 512 bytes](https://elixir.bootlin.com/linux/v5.19.17/source/include/linux/filter.h#L86).

Las llamadas finales se realizan con la función auxiliar `bpf_tail_call()`, cuya firma es la siguiente:

```c
long bpf_tail_call(void *ctx, struct bpf_map *prog_array_map, u32 index)
```

El significado de los tres argumentos de esta función es el siguiente:

- `ctx` permite pasar el contexto desde el programa eBPF que llama al programa llamado.
- `prog_array_map` es un mapa eBPF de tipo `BPF_MAP_TYPE_PROG_ARRAY`, utilizado para guardar un conjunto de descriptores de fichero que identifican programas eBPF.
- `index` indica qué programa de ese conjunto de programas eBPF debe llamarse..

Esta función auxiliar es un poco inusual, porque si se ejecuta correctamente, nunca volverá. La pila del programa eBPF en ejecución será reemplazada por el programa llamado. Si el programa especificado no existe en el mapa, puede fallar. En ese caso, el programa que llama seguirá ejecutándose.

El código en espacio de usuario debe (como siempre) cargar todos los programas eBPF en el núcleo y configurar el mapa de matriz de programas (program array map).

Veamos un sencillo ejemplo en Python escrito con BCC; puedes encontrar el código en _chapter2/hello-tail.py_ en el [repositorio de GitHub](https://github.com/lizrice/learning-ebpf). El programa eBPF principal se adjunta al punto de trazado (tracepoint) de entrada común a todas las llamadas al sistema. Este programa usa una llamada final para trazar mensajes de códigos de operación de llamadas al sistema concretas. Si un determinado código de operación no tiene llamada final, el programa traza un mensaje genérico.

Si usas el framework BCC, puedes hacer una llamada final de una forma algo simplificada:

```c
prog_array_map.call(ctx, index)
```

Antes de pasar el código al paso de compilación, BCC reescribe esta línea así:

```c
bpf_tail_call(ctx, prog_array_map, index)
```

Aquí tienes el código fuente del programa eBPF y su llamada final:

```c
BPF_PROG_ARRAY(syscall, 300);  // 1

int hello(struct bpf_raw_tracepoint_args *ctx) {  // 2
    int opcode = ctx->args[1];  // 3
    syscall.call(ctx, opcode);  // 4
    bpf_trace_printk("Another syscall: %d", opcode);  // 5
    return 0;
}

int hello_exec(void *ctx) {  // 6
    bpf_trace_printk("Executing a program");
    return 0;
}

int hello_timer(struct bpf_raw_tracepoint_args *ctx) {  // 7
    int opcode = ctx->args[1];
    switch (opcode) {
        case 222:
            bpf_trace_printk("Creating a timer");
            break;
        case 226:
            bpf_trace_printk("Deleting a timer");
            break;
        default:
            bpf_trace_printk("Some other timer operation");
            break;
    }
    return 0;
}

int ignore_opcode(void *ctx) {  // 8
    return 0;
}
```

1. BCC proporciona una macro `BPF_PROG_ARRAY` para definir fácilmente un mapa de tipo `BPF_MAP_TYPE_PROG_ARRAY`. Llamé a este mapa `syscall` y establecí 300 entradas[^9], que debería ser suficiente para este ejemplo.
2. En el código en espacio de usuario que verás más adelante, adjuntaré este programa eBPF al punto de trazado sin filtrar (raw tracepoint) `sys_enter`, que se dispara ante cualquier llamada al sistema. El contexto que recibe un programa eBPF adjuntado a un punto de trazado sin filtrar se pasa en forma de estructura `bpf_raw_tracepoint_args`.
3. Para `sys_enter`, los parámetros del punto de trazado sin filtrar incluyen el código de operación (opcode) que identifica la llamada al sistema en curso.
4. Aquí hacemos una llamada final a la entrada del matriz de programas cuyo índice coincide con el código de operación. BCC reescribe esta línea de código como una llamada a la función auxiliar `bpf_tail_call()` antes de pasar el código fuente al compilador.
5. Si la llamada final tiene éxito, esta línea de código que traza el valor del código de operación nunca se ejecutará. La uso para proporcionar una línea de trazado por defecto para los códigos de operación que no tienen una entrada de programa correspondiente en el mapa.
6. `hello_exec()` es un programa que se cargará en el mapa de matriz de programas `syscall`. Cuando el código de operación indica que la llamada al sistema es `execve()`, se ejecutará como llamada final. Solo genera una línea de trazado que indica al usuario que se está ejecutando un programa nuevo.
7. `hello_timer()` es otro programa que se cargará en el matriz de programas `syscall`. En este ejemplo será referenciado por varias entradas en la matriz de programas.
8. `ignore_opcode()` es un programa de llamada final que no hace nada. Lo uso para las llamadas al sistema para las que no deseo generar ningún trazado.

Ahora veamos el código en espacio de usuario que carga y gestiona este conjunto de programas eBPF:

```python
b = BPF(text=program)
b.attach_raw_tracepoint(tp="sys_enter", fn_name="hello")  # 1

ignore_fn = b.load_func("ignore_opcode", BPF.RAW_TRACEPOINT)  # 2
exec_fn = b.load_func("hello_exec", BPF.RAW_TRACEPOINT)
timer_fn = b.load_func("hello_timer", BPF.RAW_TRACEPOINT)

prog_array = b.get_table("syscall")
prog_array[ct.c_int(59)] = ct.c_int(exec_fn.fd)  # 3
prog_array[ct.c_int(222)] = ct.c_int(timer_fn.fd)
prog_array[ct.c_int(223)] = ct.c_int(timer_fn.fd)
prog_array[ct.c_int(224)] = ct.c_int(timer_fn.fd)
prog_array[ct.c_int(225)] = ct.c_int(timer_fn.fd)
prog_array[ct.c_int(226)] = ct.c_int(timer_fn.fd)

# Ignora algunas llamadas al sistema muy frecuentes
prog_array[ct.c_int(21)] = ct.c_int(ignore_fn.fd)
prog_array[ct.c_int(22)] = ct.c_int(ignore_fn.fd)
prog_array[ct.c_int(25)] = ct.c_int(ignore_fn.fd)
...

b.trace_print()
```

1. Esta vez, el código en espacio de usuario no se adjunta a un kprobe, sino que adjunta el programa eBPF principal al punto de trazado `sys_enter`.
2. Llamar a `b.load_func()` devuelve un descriptor de fichero para cada programa de llamada final. Ten en cuenta que las llamadas finales necesitan el mismo tipo de programa que su programa padre: en este ejemplo `BPF.RAW_TRACEPOINT`. También hay que señalar que cada programa de llamada final es en sí mismo un programa eBPF independiente.
3. El código en espacio de usuario crea entradas en el mapa `syscall`. No es necesario rellenar una entrada para cada posible código de operación; si un determinado código de operación no tiene entrada, eso solo significa que no se realizará ninguna llamada final. Además, es perfectamente válido que varias entradas apunten al mismo programa eBPF. En ese caso, quiero que se ejecute la llamada final `hello_timer()` para gestionar un conjunto de llamadas al sistema relacionadas con temporizadores.
4. Algunas llamadas al sistema en el sistema son ejecutadas con frecuencia por el sistema; si se generara una línea de trazado para cada llamada al sistema, la salida de trazado sería ilegible. Para algunas llamadas al sistema usé la llamada final `ignore_opcode()` para gestionarlas.
5. Imprime la salida de trazado en pantalla hasta que el usuario termina el programa.

Ejecutar este programa generará salida de trazado para cada llamada al sistema ejecutada en el ordenador (virtual), a menos que la entrada correspondiente al código de operación esté enlazada a la llamada final `ignore_opcode()`. Aquí tienes una salida de ejemplo de ejecutar el comando `ls` desde otra terminal (se han omitido algunos detalles por legibilidad):

```bash
./hello-tail.py
b' hello-tail.py-2767 ... Another syscall: 62'
b' hello-tail.py-2767 ... Another syscall: 62'
...
b'          bash-2626 ... Executing a program'
b'          bash-2626 ... Another syscall: 220'
...
b'         <...>-2774 ... Creating a timer'
b'         <...>-2774 ... Another syscall: 48'
b'         <...>-2774 ... Deleting a timer'
...
b'            ls-2774 ... Another syscall: 61'
b'            ls-2774 ... Another syscall: 61'
...
```

Las llamadas al sistema concretas que se ejecutan no son lo importante, pero puedes ver que se llaman distintas llamadas finales y que generan mensajes de trazado. También puedes ver que, para los códigos de operación que no tienen una entrada correspondiente en el mapa de programas de llamada final, se genera el mensaje por defecto `Another syscall`.

> [!NOTE]
>
> Consulta el artículo de blog de Paul Chaignon sobre el [coste de las llamadas finales BPF (cost of BPF tail calls)](https://pchaigno.github.io/ebpf/2021/03/22/cost-bpf-tail-calls.html) en distintas versiones del núcleo.

Desde la versión 4.2 del núcleo, eBPF empezó a admitir las llamadas finales, pero durante mucho tiempo las llamadas finales y las llamadas de función de BPF a BPF (BPF to BPF function calls) fueron incompatibles. Esta restricción se levantó en la versión 5.10 del núcleo[^10].

Las llamadas finales pueden encadenarse hasta 33 veces como máximo, y sumado a que el límite de complejidad de instrucciones de cada programa eBPF es de 1 millón de instrucciones, esto significa que hoy en día los programadores eBPF tienen mucha flexibilidad para escribir código muy complejo que se ejecuta por completo en el núcleo.

## Resumen

Espero que mostrar algunos ejemplos concretos de programas eBPF te haya ayudado en este capítulo a consolidar tu modelo mental del código eBPF que se ejecuta en el núcleo y que se dispara por eventos. También has visto ejemplos de uso de mapas BPF para pasar datos desde el núcleo al espacio de usuario.

El uso del framework BCC ha ocultado muchos detalles sobre cómo se construyen los programas, cómo se cargan en el núcleo y cómo se adjuntan a eventos. En el próximo capítulo te mostraré otra forma de escribir «Hola mundo» y profundizaré en estos detalles ocultos.

## Ejercicios

Si quieres explorar más «Hola mundo», aquí tienes algunas actividades opcionales que quizá quieras probar (o pensar en ellas):

1. Modifica el programa eBPF _hello-buffer.py_ para que genere mensajes de trazado diferentes para IDs de proceso pares e impares.

2. Modifica _hello-map.py_ para que el código eBPF se dispare por varias llamadas al sistema. Por ejemplo, `openat()` se usa a menudo para abrir ficheros y `write()` para escribir datos en un fichero. Primero puedes adjuntar el programa eBPF _hello_ a varios kprobes de llamadas al sistema. Luego intenta modificar una versión del programa eBPF _hello_ para distintas llamadas al sistema y demuestra que puedes acceder al mismo mapa desde varios programas diferentes.

3. El programa eBPF _hello-tail.py_ es un ejemplo de un programa adjuntado al punto de trazado sin filtrar `sys_enter`. Cuando se llama a *cualquier* llamada al sistema, se dispara ese punto de trazado. Modifica _hello-map.py_ adjuntándolo al mismo punto de trazado sin filtrar `sys_enter` para mostrar el número total de llamadas al sistema emitidas por cada ID de usuario.
   Aquí tienes una salida de ejemplo que obtuve tras hacer esa modificación:

   ```bash
   $ ./hello-map.py
   ID 104: 6   ID 0: 225
   ID 104: 6   ID 101: 34  ID 100: 45  ID 0: 332   ID 501: 19
   ID 104: 6   ID 101: 34  ID 100: 45  ID 0: 368   ID 501: 38
   ID 104: 6   ID 101: 34  ID 100: 45  ID 0: 533   ID 501: 57
   ```

4. [La macro `RAW_TRACEPOINT_PROBE` que proporciona BCC](https://github.com/iovisor/bcc/blob/master/docs/reference_guide.md#7-raw-tracepoints) simplifica el proceso de adjuntar a un punto de trazado sin filtrar, y le dice al código BCC en espacio de usuario que lo adjunte automáticamente al punto de trazado especificado. Intenta usarla en _hello-tail.py_, como se muestra a continuación:

   - Sustituye la definición de la función `hello()` por `RAW_TRACEPOINT_PROBE(sys_enter)`.
   - Elimina del código Python la llamada explícita de adjuntar `b.attach_raw_tracepoint()`.

   Deberías ver que BCC la adjunta automáticamente y que el programa funciona correctamente. Este es un ejemplo de las muchas macros cómodas que proporciona BCC.

5. Puedes modificar más _hello_map.py_ para que la clave en la tabla hash identifique una llamada al sistema concreta (en lugar de un usuario concreto). La salida mostrará cuántas veces se ha llamado a esa llamada al sistema en todo el sistema.

[^1]: Escribí este código originalmente para una charla llamada «Guía para principiantes de programación eBPF». Puedes encontrar el código original y enlaces a las diapositivas y el vídeo en [https://github.com/lizrice/ebpf-beginners](https://github.com/lizrice/ebpf-beginners).
[^2]: A partir de la versión 5.5 del núcleo, hay una forma más eficiente de adjuntar un programa eBPF a una función, que usa fentry (y su correspondiente fexit, en lugar de kretprobe para la salida de la función). Hablaré de este tema en capítulos posteriores del libro, pero ahora, para mantener lo más sencillos posible los ejemplos de este capítulo, sigo usando kprobe.
[^3]: A menudo uso VSCode para conectarme de forma remota a una máquina virtual en la nube. Esa máquina virtual ejecuta una gran cantidad de scripts de Node, que generan mucha información de trazado proveniente de esta aplicación «Hola mundo».
[^4]: Algunos comandos (como `echo`, un ejemplo habitual) pueden ser comandos integrados de la shell, que se ejecutan como parte del proceso de la shell en lugar de ejecutar un programa nuevo. Por tanto, esos comandos no dispararán el evento `execve()` y no generarán información de trazado.
[^5]: C++ lo admite, pero C no.
[^6]: Los 32 bits bajos son el *ID de grupo de hilos (thread group ID)*. Para un proceso de un solo hilo, esto coincide con el ID de proceso; para un proceso con varios hilos, a los hilos adicionales se les asignan ID diferentes. La documentación de la biblioteca GNU C describe muy bien la diferencia entre [ID de proceso e ID de grupo de hilos](https://www.gnu.org/software/libc/manual/html_node/Process-Identification.html).
[^7]: Esto es solo código de ejemplo, ¡así que no me preocupo por la limpieza ante interrupciones de teclado u otros detalles!
[^8]: Este principio suele denominarse «DRY» («Don’t Repeat Yourself», «no te repitas a ti mismo»), popularizado por [The Pragmatic Programmer (El programador pragmático)](https://media.pragprog.com/titles/tpp20/dry.pdf).
[^9]: En Linux hay unas 300 llamadas al sistema; como en este ejemplo no he usado las llamadas al sistema añadidas recientemente, esa cantidad ya es suficiente.
[^10]: Hacer llamadas finales desde subprogramas BPF requiere compatibilidad del compilador JIT, un concepto que encontrarás en el próximo capítulo. En la versión del núcleo que usé para escribir los ejemplos de este libro, solo el compilador JIT de x86 admite esta función, aunque [en la versión 6.0 del núcleo también se añadió compatibilidad para ARM](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=d4609a5d8c70d21b4a3f801cf896a3c16c613fe1).
