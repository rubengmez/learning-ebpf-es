# Capítulo 4. La llamada al sistema bpf()

Como viste en el capítulo 1, cuando una aplicación del espacio de usuario quiere que el núcleo realice alguna operación en su nombre, utiliza la API de llamadas al sistema para emitir la solicitud. Por tanto, si una aplicación del espacio de usuario quiere cargar un programa eBPF en el núcleo, inevitablemente intervendrán algunas llamadas al sistema. En realidad, esa llamada al sistema es `bpf()`. En este capítulo te mostraré cómo usarla para cargar programas eBPF y mapas, e interactuar con ellos.

Cabe señalar que el código eBPF que se ejecuta en el núcleo no utiliza llamadas al sistema para acceder a los mapas. La interfaz de llamadas al sistema es solo para aplicaciones del espacio de usuario. En su lugar, los programas eBPF utilizan funciones auxiliares para leer y escribir en los mapas; en los dos capítulos anteriores ya has visto ejemplos de ello.

Si escribes tú mismo programas eBPF, lo más probable es que no llames directamente a estas llamadas al sistema `bpf()`. Más adelante en el libro hablaré de algunas bibliotecas que proporcionan abstracciones de nivel superior para facilitar su uso. Aun así, esas abstracciones suelen corresponderse directamente con los comandos de llamada al sistema de bajo nivel que verás en este capítulo. Utilices la biblioteca que utilices, necesitarás dominar las operaciones subyacentes — cargar programas, crear y acceder a mapas, etc.—, que se presentan en este capítulo.

Antes de mostrarte un ejemplo de la llamada al sistema `bpf()`, veamos primero [la descripción de la página de manual de `bpf()`](https://man7.org/linux/man-pages/man2/bpf.2.html), es decir, que `bpf()` se utiliza para «ejecutar comandos sobre mapas o programas BPF extendidos». También nos dice que la firma de función de `bpf()` es la siguiente:

```c
int bpf(int cmd, union bpf_attr *attr, unsigned int size);
```

El primer parámetro de `bpf()`, `cmd`, especifica el comando que se debe ejecutar. La llamada al sistema `bpf()` no ejecuta una sola operación: se pueden utilizar muchos comandos diferentes para operar sobre programas eBPF y mapas. La figura 4-1 muestra algunos de los comandos habituales que el código del espacio de usuario podría utilizar para cargar programas eBPF, crear mapas, adjuntar el programa a un evento y acceder a los pares clave-valor de un mapa.

![Alt text](figure-4-1.png)

_Figura 4-1. Un programa del espacio de usuario utiliza llamadas al sistema para interactuar con programas eBPF y mapas en el núcleo_

El parámetro `attr` de la llamada al sistema `bpf()` contiene los datos necesarios para especificar los argumentos del comando, mientras que `size` indica el número de bytes de datos en `attr`.

Ya te encontraste con `strace` en el capítulo 1, cuando lo utilicé para mostrarte cómo el código del espacio de usuario emite muchas solicitudes a través de la API de llamadas al sistema. En este capítulo lo utilizaré para demostrar el uso de la llamada al sistema `bpf()`. La salida de `strace` incluye los parámetros de cada llamada al sistema, pero para evitar que la salida de los ejemplos de este capítulo sea demasiado abrumadora, omitiré gran cantidad de detalles, salvo aquellos detalles especialmente interesantes del parámetro `attr`.

> [!NOTE]
>
> Puedes encontrar el código y las instrucciones para configurar el entorno de ejecución en _[github.com/lizrice/learning-ebpf](https://github.com/lizrice/learning-ebpf)_. El código de este capítulo se encuentra en el directorio _chapter4_.

En este ejemplo utilizaré un programa BCC llamado _hello-buffer-config.py_, creado a partir del ejemplo que viste en el capítulo 2. Al igual que el ejemplo _hello-buffer.py_, este programa envía cada vez que se ejecuta un mensaje al búfer perf, pasando información sobre los eventos de la llamada al sistema `execve()` desde el núcleo al espacio de usuario. La novedad de esta versión es que permite configurar mensajes diferentes para cada ID de usuario.

A continuación se muestra el código fuente eBPF:

```c
struct user_msg_t {  // 1
   char message[12];
};

BPF_HASH(config, u32, struct user_msg_t);  // 2

BPF_PERF_OUTPUT(output);  // 3

struct data_t {  // 4
   int pid;
   int uid;
   char command[16];
   char message[12];
};

int hello(void *ctx) {  // 5
   struct data_t data = {};
   struct user_msg_t *p;
   char message[12] = "Hello World";

   data.pid = bpf_get_current_pid_tgid() >> 32;
   data.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;

   bpf_get_current_comm(&data.command, sizeof(data.command));

   p = config.lookup(&data.uid);  // 6
   if (p != 0) {
      bpf_probe_read_kernel(&data.message, sizeof(data.message), p->message);
   } else {
      bpf_probe_read_kernel(&data.message, sizeof(data.message), message);
   }

   output.perf_submit(ctx, &data, sizeof(data));

   return 0;
}
```

1. Esta línea de código define una estructura `user_msg_t` para guardar un mensaje de 12 caracteres.
2. La macro BCC `BPF_HASH` se utiliza para definir un mapa de tabla hash llamado `config`. Almacenará valores de tipo `user_msg_t`, con claves de tipo `u32`, un tipo adecuado para un ID de usuario. (Si no se especifican los tipos de la clave y del valor, BCC por defecto establecerá ambos en `u64`.)
3. La definición de la salida del búfer `perf` es exactamente la misma que en el capítulo 2. Puedes enviar cualquier dato al búfer, así que no es necesario especificar aquí ningún tipo de dato...
4. ... aunque en realidad en este ejemplo el programa siempre envía una estructura `data_t`. Esto no ha cambiado respecto al ejemplo del capítulo 2.
5. La mayor parte del resto del programa eBPF no ha cambiado respecto a la versión de `hello()` que viste antes.
6. La única diferencia es que, después de usar la función auxiliar para obtener el ID de usuario, el código busca en el mapa hash `config` una entrada con ese ID de usuario como clave. Si se encuentra una entrada coincidente, el mensaje que contiene el valor sustituirá al «Hello World» por defecto.

El código de Python añade dos líneas:

```python
b["config"][ct.c_int(0)] = ct.create_string_buffer(b"Hey root!")
b["config"][ct.c_int(501)] = ct.create_string_buffer(b"Hi user 501!")
```

Ellas definen en la tabla hash `config` los mensajes para los ID de usuario 0 y 501, que corresponden al ID de usuario root y a mi ID de usuario en esa máquina virtual. Este código utiliza el paquete `ctypes` de Python para asegurarse de que los tipos de la clave y del valor sean los mismos que la definición de `user_msg_t` en lenguaje C.

A continuación se muestra parte de la salida de este ejemplo, junto con los comandos que ejecuté en un segundo terminal:

```bash
Terminal 1                                   Terminal 2
$ ./hello-buffer-config.py
37926 501 bash Hi user 501! 				ls
37927 501 bash Hi user 501! 				sudo ls
37929 0 sudo Hey root!
37931 501 bash Hi user 501! 				sudo -u daemon ls
37933 1 sudo Hello World
```

Ahora que ya conoces el funcionamiento de este programa, quiero mostrarte las llamadas al sistema `bpf()` que utiliza cuando se ejecuta. Volveré a ejecutar el programa con `strace` y especificaré `-e bpf` para indicar que solo me interesa ver la llamada al sistema `bpf()`:

```bash
$ strace -e bpf ./hello-buffer-config.py
```

Si lo pruebas tú mismo, verás varias instancias en las que se llama a esta llamada al sistema. En cada instancia verás el comando que indica qué operación debe realizar la llamada al sistema `bpf()`. A grandes rasgos, es algo como esto:

```bas
bpf(BPF_BTF_LOAD, ...) = 3
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_PERF_EVENT_ARRAY...) = 4
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_HASH...) = 5
bpf(BPF_PROG_LOAD, {prog_type=BPF_PROG_TYPE_KPROBE,...prog_name="hello",...) = 6
bpf(BPF_MAP_UPDATE_ELEM, ...}
...
```

Analicemos esas llamadas una por una. Ni tú ni yo tenemos paciencia infinita, ¡así que no voy a hablar de cada parámetro de cada llamada! Me centraré en las partes que creo que ayudan a contar lo que ocurre cuando un programa del espacio de usuario interactúa con programas eBPF.

## Cargar datos BTF

La primera llamada a `bpf()` que vi fue la siguiente:

```bash
bpf(BPF_BTF_LOAD, {btf="\237\353\1\0...}, 128) = 3
```

En esta salida, el comando que ves es `BPF_BTF_LOAD`. Es (al menos en el momento de escribir estas líneas) uno de los conjuntos de comandos válidos mejor documentados en el código fuente del núcleo[^1].

Si utilizas un núcleo de Linux relativamente antiguo, puede que no veas ninguna llamada con este comando, porque está relacionado con BTF[^2] (BPF Type Format, formato de tipos BPF). BTF permite portar programas eBPF entre versiones diferentes del núcleo, de modo que puedas compilar un programa en una máquina y utilizarlo en otra que posiblemente use una versión distinta del núcleo y, por tanto, tenga estructuras de datos del núcleo diferentes. Hablaré de esto con más detalle en el capítulo 5.

Esta llamada a `bpf()` carga un bloque de datos BTF en el núcleo, y el valor devuelto por la llamada al sistema `bpf()` (en mi ejemplo, `3`) es el descriptor de fichero que hace referencia a esos datos.

> [!NOTE]
>
> *El descriptor de fichero* es el identificador de un fichero abierto (o de un objeto de tipo fichero). Si abres un fichero (utilizando la llamada al sistema `open()` o `openat()`), el valor devuelto es un descriptor de fichero, que luego se pasa como parámetro a otras llamadas al sistema, como `read()` o `write()`, para realizar operaciones sobre ese fichero. Este bloque de datos no es exactamente un fichero, pero recibe un descriptor de fichero como identificador, que puede utilizarse para operaciones relacionadas posteriores.

## Crear mapas

La siguiente llamada a `bpf()` crea el mapa de búfer perf `output`:

```bash
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_PERF_EVENT_ARRAY, , key_size=4,
value_size=4, max_entries=4, ... map_name="output", ...}, 128) = 4
```

Puedes deducir por el nombre del comando `BPF_MAP_CREATE` que esta llamada sirve para crear un mapa eBPF. Se puede ver que el tipo de este mapa es `PERF_EVENT_ARRAY` y se llama `output`. En este mapa de evento perf, tanto la clave como el valor tienen 4 bytes de longitud. En el mapa caben como máximo 4 pares clave-valor, lo que define el campo `max_entries`; más adelante en este capítulo explicaré por qué este mapa tiene cuatro entradas. El valor devuelto `4` es el descriptor de fichero que el código del espacio de usuario utiliza para acceder al mapa `output`.

La siguiente llamada a `bpf()` en la salida creó el mapa `config`:

```bash
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_HASH, key_size=4, value_size=12,
max_entries=10240... map_name="config", ...btf_fd=3,...}, 128) = 5
```

Este mapa está definido como un mapa de tabla hash, con una clave de 4 bytes de longitud (que corresponde a un entero de 32 bits que puede usarse para guardar un ID de usuario) y un valor de 12 bytes de longitud (que coincide con la longitud de la estructura `msg_t`). No especifiqué el tamaño de la tabla, así que esta utilizó el tamaño por defecto de BCC, con 10.240 entradas.

Esta llamada a `bpf()` también devolvió un descriptor de fichero `5`, que se utilizará en futuras llamadas al sistema para hacer referencia a este mapa `config`.

También puedes ver el campo `btf_fd=3`, que dice al núcleo que utilice el descriptor de fichero BTF `3` obtenido anteriormente. Como verás en el capítulo 5, la información BTF describe la disposición de las estructuras de datos; incluirla en la definición del mapa significa disponer de información sobre la disposición de los tipos de clave y valor utilizados en el mapa. Las herramientas como `bpftool` la utilizan para imprimir con un formato agradable los volcados de los mapas, de modo que sean más fáciles de entender para las personas: en el capítulo 3 viste ejemplos de ello.

## Cargar el programa

Hasta ahora has visto que el programa de ejemplo utiliza llamadas al sistema para cargar datos BTF en el núcleo y crear algunos mapas eBPF. A continuación, carga el programa eBPF en el núcleo mediante la siguiente llamada a `bpf()`:

```bash
bpf(BPF_PROG_LOAD, {prog_type=BPF_PROG_TYPE_KPROBE, insn_cnt=44,
insns=0xffffa836abe8, license="GPL", ... prog_name="hello", ...
expected_attach_type=BPF_CGROUP_INET_INGRESS, prog_btf_fd=3,...}, 128) = 6
```

Aquí hay algunos campos interesantes:

- El campo `prog_type` describe el tipo de programa; aquí indica que se adjuntará a un kprobe. En el capítulo 7 aprenderás más sobre los tipos de programa.
- El campo `insn_cnt` significa «recuento de instrucciones». Es el número de instrucciones de bytecode del programa.
- Las instrucciones de bytecode que componen este programa eBPF se guardan en la memoria en la dirección especificada por el campo `insns`.
- Este programa está especificado con licencia GPL para poder utilizar funciones auxiliares BPF con licencia GPL.
- El nombre del programa es `hello`.
- Que `expected_attach_type` sea `BPF_CGROUP_INET_INGRESS` puede resultar sorprendente, porque suena a algo relacionado con el tráfico de red entrante, pero sabes que este programa eBPF se va a adjuntar a un kprobe. En realidad, el campo `expected_attach_type` solo se utiliza para algunos tipos de programa, y `BPF_PROG_TYPE_KPROBE` no es uno de ellos. `BPF_CGROUP_INET_INGRESS` es, precisamente, el primero de la lista de tipos de adjunción BPF[^3], así que su valor es 0.
- El campo `prog_btf_fd` dice al núcleo qué bloque de los datos BTF cargados previamente debe utilizarse con este programa. Aquí el valor `3` corresponde al descriptor de fichero que se devolvió en la llamada al sistema `BPF_BTF_LOAD` (el mismo bloque de datos BTF que se utilizó para el mapa `config`).

Si el programa no supera la verificación (lo comentaré en el capítulo 6), esta llamada al sistema devolverá un valor negativo, pero aquí puedes ver que devuelve el descriptor de fichero **6**. Recapitulando, en este punto el significado de los descriptores de fichero es el que se muestra en la tabla 4-1.

Si el programa no supera la verificación (lo comentaré en el capítulo 6), esta llamada al sistema devolverá un valor negativo, pero aquí puedes ver que devuelve el descriptor de fichero `6`. En resumen, en este punto el significado de los descriptores de fichero es el que se muestra en la tabla 4-1.

_Tabla 4-1. Descriptores de fichero tras cargar el programa al ejecutar hello-buffer-config.py_

| Descriptor de fichero | Representa |
| ---------- | ------------------------ |
| 3          | Datos BTF |
| 4          | Mapa de búfer perf `output` |
| 5          | Mapa de tabla hash `config` |
| 6          | Programa eBPF `hello` |

## Modificar un mapa desde el espacio de usuario

Ya has visto en el código fuente de Python del espacio de usuario las líneas de código que configuran mensajes especiales para el usuario root con ID de usuario 0 y para el usuario con ID 501:

```bash
b["config"][ct.c_int(0)] = ct.create_string_buffer(b"Hey root!")
b["config"][ct.c_int(501)] = ct.create_string_buffer(b"Hi user 501!")
```

Puedes ver que estas entradas se definen en el mapa mediante la siguiente llamada al sistema:

```bash
bpf(BPF_MAP_UPDATE_ELEM, {map_fd=5, key=0xffffa7842490, value=0xffffa7a2b410, flags=BPF_ANY}, 128) = 0
```

El comando `BPF_MAP_UPDATE_ELEM` se utiliza para actualizar los pares clave-valor de un mapa. El flag `BPF_ANY` indica que, si la clave no existe en el mapa, debe crearse. Hay dos llamadas de este tipo, que corresponden a las dos entradas configuradas para dos ID de usuario distintos.

El campo `map_fd` se utiliza para identificar el mapa sobre el que se está operando. Aquí puedes ver que es `5`, el descriptor de fichero devuelto cuando se creó previamente el mapa `config`.

El núcleo asigna los descriptores de fichero a un proceso concreto, así que este valor `5` solo es válido para ese proceso concreto del espacio de usuario en el que se ejecuta este programa Python. Sin embargo, varios programas del espacio de usuario (y varios programas eBPF en el núcleo) pueden acceder al mismo mapa. Dos programas del espacio de usuario que acceden al mismo mapa en el núcleo pueden recibir valores de descriptor de fichero distintos; del mismo modo, dos programas del espacio de usuario pueden tener el mismo valor de descriptor de fichero para mapas completamente distintos.

La clave y el valor son ambos punteros, así que no es posible determinar los valores numéricos de la clave ni del valor a partir de la salida de `strace`. No obstante, puedes usar `bpftool` para ver el contenido del mapa y ver algo parecido a esto:

```bash
$ bpftool map dump name config
[{
         "key": 0,
         "value": {
             "message": "Hey root!"
         }
     },{
         "key": 501,
         "value": {
             "message": "Hi user 501!"
         }
     }
]
```

¿Cómo sabe `bpftool` formatear la salida? Por ejemplo, ¿cómo sabe que el valor es una estructura que contiene un campo llamado **message** con una cadena? La respuesta es que utiliza las definiciones de la información BTF contenida en la llamada al sistema **BPF_MAP_CREATE** que define este mapa. En el próximo capítulo verás más detalles sobre cómo BTF transmite esta información.

¿Cómo sabe `bpftool` formatear esta salida? Por ejemplo, ¿cómo sabe que el valor es una estructura que contiene una cadena en un campo llamado message? La respuesta está en que utiliza la información BTF (BPF Type Format) incluida mediante la llamada al sistema `BPF_MAP_CREATE` al definir este mapa. En el próximo capítulo aprenderás más detalles sobre cómo BTF transmite esta información.

Ahora ya has visto cómo el espacio de usuario interactúa con el núcleo para cargar programas y mapas, y para actualizar la información de los mapas. En la secuencia de llamadas al sistema que has visto hasta ahora, el programa aún no se ha adjuntado a ningún evento. Este paso debe realizarse, de lo contrario el programa nunca se activará.

Cabe señalar que los distintos tipos de programas eBPF se adjuntan a distintos eventos de muchas formas diferentes. Más adelante en este capítulo te mostraré cómo, en este ejemplo, se utiliza una llamada al sistema para adjuntar el programa a un evento kprobe, un proceso que no implica una llamada a `bpf()`. En cambio, en los ejercicios al final de este capítulo mostraré otro ejemplo que ilustra cómo adjuntar un programa a un evento de punto de seguimiento bruto (raw tracepoint) mediante una llamada al sistema `bpf()`.

Antes de entrar en estos detalles, quiero hablar de lo que ocurre cuando detienes la ejecución del programa. Descubrirás que el programa y los mapas se descargan automáticamente, porque el núcleo utiliza los *recuentos de referencias (reference counts)* para hacer su seguimiento.

## Referencias a programas y mapas BPF

Sabes que cargar un programa BPF en el núcleo utilizando la llamada al sistema `bpf()` devuelve un descriptor de fichero. En el núcleo, este descriptor de fichero es una referencia al programa. El proceso del espacio de usuario que inició la llamada al sistema posee este descriptor de fichero; cuando ese proceso termina, el descriptor de fichero se libera y el recuento de referencias del programa disminuye. Cuando un programa BPF ya no tiene ninguna referencia, el núcleo elimina ese programa.

Cuando *fijas (pin)* un programa al sistema de ficheros, se crea una referencia adicional.

### Fijación (pinning)

Ya viste la operación de fijación en el capítulo 3, utilizando el siguiente comando:

```bash
bpftool prog load hello.bpf.o /sys/fs/bpf/hello
```

> [!NOTE]
>
> Estos objetos fijados no son ficheros reales persistidos en el disco. Se crean en un sistema de ficheros pseudo, un sistema de ficheros que se comporta como un sistema de ficheros habitual basado en disco, con directorios y ficheros. Pero se conservan en memoria, lo que significa que no se mantendrán en su sitio cuando el sistema se reinicie.

Si `bpftool` te permitiera cargar un programa sin fijarlo, no tendría sentido, porque cuando `bpftool` termina, el descriptor de fichero se libera y, si el recuento de referencias es cero, el programa se elimina, así que no realizaría ninguna función útil. Pero fijar el programa al sistema de ficheros significa que el programa tiene una referencia adicional, así que el programa sigue cargado una vez finalizado el comando.

El recuento de referencias también aumenta cuando un programa BPF se adjunta al gancho que lo activa. El comportamiento de estos recuentos de referencias depende del tipo de programa BPF. En el capítulo 7 aprenderás más sobre estos tipos de programa, pero algunos están relacionados con el seguimiento (como kprobes y tracepoints) y siempre están asociados a un proceso del espacio de usuario; para estos tipos de programas eBPF, cuando ese proceso termina, el recuento de referencias del núcleo disminuye. Los programas adjuntados en la pila de protocolos de red o en cgroups (abreviatura de «control group», grupo de control) no están asociados a ningún proceso del espacio de usuario, así que incluso si el programa del espacio de usuario que los cargó termina, permanecen en su sitio. Cuando utilizaste el comando `ip link` para cargar un programa XDP, ya viste un ejemplo de esto:

```bash
ip link set dev eth0 xdp obj hello.bpf.o sec xdp
```

El comando `ip` ya ha terminado, no se definió ninguna ubicación fijada, pero aun así `bpftool` mostrará que el programa XDP ya está cargado en el núcleo:

```bash
$ bpftool prog list
…
1255: xdp name hello tag 9d0e949f89f1a82c gpl
        loaded_at 2022-11-01T19:21:14+0000 uid 0
        xlated 48B jited 108B memlock 4096B map_ids 612
```

El recuento de referencias de este programa no es cero porque, una vez finalizado el comando `ip link`, la adjunción al gancho XDP sigue existiendo.

Los mapas eBPF también tienen recuentos de referencias y también se limpian cuando su recuento de referencias baja a cero. Cada programa eBPF que utiliza un mapa aumenta el recuento, y el descriptor de fichero que un programa del espacio de usuario mantiene sobre el mapa también lo aumenta.

Es posible que el código fuente de un programa eBPF defina un mapa que en realidad el programa no referencia. Supón que quieres almacenar algunos metadatos sobre el programa; puedes definirlos como una variable global y, como viste en el capítulo anterior, esa información se almacena en un mapa. Si el programa eBPF no realiza ninguna operación sobre ese mapa, no se creará automáticamente ningún recuento de referencias entre el programa y el mapa. Existe una llamada al sistema `BPF(BPF_PROG_BIND_MAP)`, que se utiliza para asociar el mapa con el programa, para que el mapa no se limpie inmediatamente cuando el cargador del espacio de usuario termine y ya no mantenga una referencia de descriptor de fichero al mapa.

Los mapas también pueden fijarse al sistema de ficheros, y un programa del espacio de usuario puede obtener acceso al mapa a través de la ruta del mapa.

> [!NOTE]
>
> Alexei Starovoitov describió muy bien los contadores de referencias BPF y los descriptores de fichero en el artículo de su blog [«El ciclo de vida de los objetos BPF»](https://facebookmicrosites.github.io/bpf/blog/2018/08/31/object-lifetime.html).

Otra forma de crear referencias a un programa BPF es utilizar un enlace BPF (link).

### Enlaces BPF (BPF Links)

Un enlace BPF proporciona una capa de abstracción entre un programa eBPF y el evento al que está adjuntado. El propio enlace BPF puede fijarse al sistema de ficheros, lo que crea otra referencia para el programa. Esto significa que el proceso del espacio de usuario que cargó el programa en el núcleo puede terminar y el programa seguir cargado. El descriptor de fichero del cargador del espacio de usuario se libera, lo que reduce el recuento de referencias del programa, pero debido a la existencia del enlace BPF, el recuento de referencias no será cero.

Si sigues los ejercicios al final de este capítulo, tendrás la oportunidad de ver los enlaces BPF en la práctica. Ahora volvamos a la secuencia de llamadas al sistema `bpf()` que utiliza _hello-buffer-config.py_.

## Otras llamadas al sistema implicadas en eBPF

Recapitulando, hasta ahora has visto la llamada al sistema `bpf()`, que añade al núcleo datos BTF, programas y mapas, así como datos en los mapas. Lo siguiente que se muestra en la salida de `strace` está relacionado con la configuración del búfer perf.

> [!NOTE]
>
> El resto de este capítulo profundizará en las secuencias de llamadas al sistema implicadas al utilizar el búfer perf, el búfer circular, los kprobes y la iteración sobre mapas. No todos los programas eBPF necesitan hacer estas cosas, así que si tienes prisa o te parece que el contenido es demasiado detallado, puedes saltar al resumen de este capítulo. ¡No me importará!

### Inicializar el búfer perf

Ya has visto las llamadas `bpf(BPF_MAP_UPDATE_ELEM)` que añaden entradas al mapa `config`. A continuación, la salida muestra algunas llamadas con un formato como el siguiente:

```bash
bpf(BPF_MAP_UPDATE_ELEM, {map_fd=4, key=0xffffa7842490, value=0xffffa7a2b410, flags=BPF_ANY}, 128) = 0
```

Estas llamadas se parecen mucho a las llamadas que definían las entradas del mapa `config`, solo que en este caso el descriptor de fichero del mapa es `4`, que representa el mapa de búfer perf `output`.

Como antes, la clave y el valor son punteros, así que no es posible determinar los valores numéricos de la clave ni del valor a partir de la salida de `strace`. Vi que esta llamada al sistema se repetía cuatro veces, con los mismos valores en todos los parámetros, pero no es posible saber si el valor del puntero cambiaba entre cada llamada. Al observar estas llamadas `bpf()` a `BPF_MAP_UPDATE_ELEM`, nos surgen algunas dudas sobre cómo se configura y utiliza el búfer:

- ¿Por qué hay cuatro llamadas a `BPF_MAP_UPDATE_ELEM`? ¿Tiene relación con el hecho de que el mapa `output` se creara con un máximo de cuatro entradas?
- Después de estas cuatro instancias de `BPF_MAP_UPDATE_ELEM`, no aparece ninguna llamada más a `bpf()` en la salida de `strace`. Esto puede parecer un poco extraño, porque el mapa existe para que el programa eBPF pueda escribir datos cada vez que se activa, y ya has visto los datos que muestra el código del espacio de usuario. Evidentemente, estos datos no se recuperan del mapa mediante una llamada al sistema `bpf()`, así que ¿cómo se obtienen?

Todavía no has visto ninguna evidencia de cómo se adjunta el programa eBPF al evento kprobe que lo activa. Para explicar todas estas cuestiones necesito que `strace`, al ejecutar este ejemplo, muestre más llamadas al sistema, como las siguientes:

```bash
$ strace -e bpf,perf_event_open,ioctl,ppoll ./hello-buffer-config.py
```

Para ser conciso, ignoraré las llamadas a `ioctl()` que no están relacionadas con la funcionalidad eBPF de este ejemplo.

### Adjuntar a un evento Kprobe

Ya has visto que, una vez cargado en el núcleo el programa eBPF _hello_, se le asigna el descriptor de fichero 6 para representarlo. Para adjuntar un programa eBPF a un evento también necesitas un descriptor de fichero que represente ese evento en concreto. A continuación se muestra una línea de la salida de `strace` que muestra el proceso para crear el descriptor de fichero del kprobe de `execve()`:

```bash
perf_event_open({type=0x6 /* PERF_TYPE_??? */, ...},...) = 7
```

Según [el manual de la llamada al sistema `perf_event_open()`](https://man7.org/linux/man-pages/man2/perf_event_open.2.html), esta «crea un descriptor de fichero que permite medir información de rendimiento». En la salida se puede ver que `strace` no puede interpretar el parámetro de tipo con valor 6, pero si consultas el manual más a fondo descubrirás cómo Linux admite tipos dinámicos de la unidad de medición del rendimiento (Performance Measurement Unit):

> ... debajo de _/sys/bus/event_source/devices_, cada instancia de PMU tiene un subdirectorio. En cada subdirectorio hay un fichero de tipo, cuyo contenido es un entero que puede utilizarse en el campo de tipo.

En efecto, si examinas ese directorio descubrirás un fichero _kprobe/type_:

```bash
$ cat /sys/bus/event_source/devices/kprobe/type
6
```

Desde aquí puedes ver que la llamada a `perf_event_open()` establece el tipo en `6`, lo que indica que es un evento perf de tipo kprobe.

Por desgracia, `strace` no mostró detalles que indiquen claramente la adjunción del kprobe a la llamada al sistema `execve()`, pero espero que la evidencia aquí sea suficiente para convencerte de que el descriptor de fichero devuelto representa eso.

El código de retorno de `perf_event_open()` es `7`, que representa el descriptor de fichero del evento perf del kprobe, y sabes que el descriptor de fichero `6` representa el programa eBPF _hello_. El manual de `perf_event_open()` también explica cómo utilizar `ioctl()` para crear una asociación entre ambos elementos:

> `PERF_EVENT_IOC_SET_BPF` [...] permite adjuntar un programa Berkeley Packet Filter (BPF) a un evento de punto de seguimiento kprobe existente. El parámetro es el descriptor de fichero del programa BPF creado previamente mediante la llamada al sistema `bpf (2)`.

Esto explica la siguiente llamada al sistema `ioctl()` que verás en la salida de `strace`, cuyos parámetros hacen referencia a los dos descriptores de fichero:

```bash
ioctl(7, PERF_EVENT_IOC_SET_BPF, 6) = 0
```

Y hay otra llamada a `ioctl()` para iniciar el evento kprobe:

```bash
ioctl(7, PERF_EVENT_IOC_ENABLE, 0) = 0
```

Con estos elementos, cada vez que se ejecute `execue()` en esta máquina se activará el programa eBPF.

### Configurar y leer eventos Perf

Ya he mencionado que vi cuatro llamadas a `bpf(BPF_MAP_UPDATE_ELEM)` relacionadas con el búfer perf `output`. Con el seguimiento de llamadas al sistema adicionales, la salida de `strace` muestra cuatro secuencias como las siguientes:

```bash
perf_event_open({type=PERF_TYPE_SOFTWARE, size=0 /* PERF_ATTR_SIZE_??? */,
config=PERF_COUNT_SW_BPF_OUTPUT, ...}, -1, X, -1, PERF_FLAG_FD_CLOEXEC) = Y
ioctl(Y, PERF_EVENT_IOC_ENABLE, 0) = 0
bpf(BPF_MAP_UPDATE_ELEM, {map_fd=4, key=0xffffa7842490, value=0xffffa7a2b410, flags=BPF_ANY}, 128) = 0
```

En la salida anterior utilizo la posición de `X` para representar los valores `0`, `1`, `2` y `3`. Si consultas el manual de la llamada al sistema `perf_event_open()`, verás que esto es `cpu`, y el campo que lo precede es `pid` o ID de proceso. En la página de manual se dice:

> Cuando pid == -1 y cpu >= 0, se miden todos los procesos e hilos de la CPU especificada.

Que esta secuencia se produzca cuatro veces corresponde a que mi ordenador portátil tiene cuatro núcleos de CPU. Esto explica finalmente por qué hay cuatro entradas en el mapa de búfer perf «output»: una por cada núcleo de CPU. También explica la parte «array» del nombre del tipo de mapa `BPF_MAP_TYPE_PERF_EVENT_ARRAY`, porque ese mapa no representa simplemente un único búfer circular perf, sino una matriz de búferes, uno por cada núcleo.

Si escribes programas eBPF, no tienes que preocuparte por detalles como gestionar el número de núcleos, porque las bibliotecas eBPF tratadas en el capítulo 10 se encargarán de ello por ti, pero creo que es un aspecto interesante de las llamadas al sistema que ves cuando utilizas `strace` con este programa.

Cada llamada a `perf_event_open()` devuelve un descriptor de fichero; represento esos valores con `Y`, y esos valores son `8`, `9`, `10` y `11`, respectivamente. La llamada al sistema `ioctl()` activa la salida perf para cada descriptor de fichero. La llamada al sistema `bpf()` a `BPF_MAP_UPDATE_ELEM` establece la entrada del mapa para que apunte al búfer circular perf de cada núcleo de CPU, indicando dónde debe enviar sus datos.

Después, el código del espacio de usuario puede utilizar `ppoll()` sobre los cuatro descriptores de fichero de flujo de salida, para que, sea el núcleo que sea el que ejecute el programa eBPF _hello_ en el evento kprobe `execue()` dado, pueda obtener la salida de datos. A continuación se muestra la llamada al sistema `ppoll()`:

```bash
ppoll([{fd=8, events=POLLIN}, {fd=9, events=POLLIN}, {fd=10, events=POLLIN},
{fd=11, events=POLLIN}], 4, NULL, NULL, 0) = 1 ([{fd=8, revents=POLLIN}])
```

Como verás si pruebas a ejecutar tú mismo el programa de ejemplo, estas llamadas a `ppoll()` se bloquean hasta que hay algo que leer en un descriptor de fichero. Antes de que se active `execve()` no verás el valor devuelto en la pantalla, y una vez activado `execve()`, el programa eBPF escribe datos y el espacio de usuario los recupera mediante esta llamada a `ppoll()`.

En el capítulo 2 mencioné que, si tienes un núcleo de versión 5.8 o superior, el búfer circular BPF ahora es más popular que el búfer perf[^4]. Veamos una versión modificada del mismo código de ejemplo que utiliza el búfer circular.

## Búfer circular

Como comentan [las páginas de documentación del núcleo](https://www.kernel.org/doc/html/latest/bpf/ringbuf.html), el búfer circular es superior al búfer perf en parte por optimizaciones de rendimiento y también porque garantiza que se conserve el orden de los datos, incluso si los datos los envían núcleos de CPU diferentes. Todos los núcleos comparten el mismo búfer.

Convertir _hello-buffer-config.py_ para que utilice el búfer circular no requiere muchos cambios. En el repositorio de GitHub adjunto encontrarás este ejemplo en _chapter4/hello-ring-buffer-config.py_. La tabla 4-2 muestra las diferencias.

_Tabla 4-2. Diferencias entre el código BCC de ejemplo que utiliza el búfer perf y el que utiliza el búfer circular_

| _hello-buffer-config.py_ | _hello-ring-buffer-config.py_ |
| ----------------------------------------------- | ------------------------------------------------ |
| `BPF_PERF_OUTPUT(output);`                      | `BPF_RINGBUF_OUTPUT(output, 1);`                 |
| `output.perf_submit(ctx, &data, sizeof(data));` | `output.ringbuf_output(&data, sizeof(data), 0);` |
| `b["output"].open_perf_buffer(print_event)`     | `b["output"].open_ring_buffer(print_event)`      |
| `b.perf_buffer_poll()`                          | `b.ring_buffer_poll()`                           |

Como era de esperar, dado que estos cambios solo están relacionados con el búfer de salida, las llamadas al sistema relacionadas con la carga del programa, el mapa `config` y la adjunción del programa a un evento kprobe se mantienen sin cambios.

La llamada al sistema `bpf()` que crea el mapa de búfer circular `output` es la siguiente:

```bash
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_RINGBUF, key_size=0, value_size=0,
max_entries=4096, ... map_name="output", ...}, 128) = 4
```

La principal diferencia en la salida de `strace` es que no se observan las cuatro secuencias distintas de llamadas al sistema `perf_event_open()`, `ioctl()` y `bpf(BPF_MAP_UPDATE_ELEM)` que aparecían al configurar el búfer perf. Para el búfer circular solo se comparte un descriptor de fichero entre todos los núcleos de CPU.

En el momento de escribir estas líneas, BCC utiliza el mecanismo `ppoll` que mostré antes para gestionar el búfer perf, pero utiliza el mecanismo más reciente `epoll` para esperar los datos del búfer circular. Aprovecharemos esta oportunidad para conocer la diferencia entre `ppoll` y `epoll`.

En el ejemplo del búfer perf mostré una llamada al sistema `ppoll()` generada por _hello-buffer-config.py_, como la siguiente:

```bash
ppoll([{fd=8, events=POLLIN}, {fd=9, events=POLLIN}, {fd=10, events=POLLIN},
{fd=11, events=POLLIN}], 4, NULL, NULL, 0) = 1 ([{fd=8, revents=POLLIN}])
```

Observa que esto pasa el conjunto de descriptores de fichero `8`, `9`, `10` y `11`, de los que el proceso del espacio de usuario quiere recuperar datos. Cada vez que este evento de sondeo devuelve datos, hay que volver a llamar a `ppoll()` para establecer el mismo conjunto de descriptores de fichero. Al utilizar `epoll`, el conjunto de descriptores de fichero lo gestiona un objeto del núcleo.

Puedes ver esto en la siguiente secuencia, cuando _hello-ring-buffer-config.py_, al configurar el acceso al búfer circular `output`, realiza una serie de llamadas al sistema relacionadas con `epoll`.

En primer lugar, el programa del espacio de usuario solicita al núcleo que cree una nueva instancia de `epoll`:

```bash
epoll_create1(EPOLL_CLOEXEC) = 8
```

Esto devuelve el descriptor de fichero `8`. Después hay una llamada a `epoll_ctl()` que dice al núcleo que añada el descriptor de fichero `4` (el búfer `output`) al conjunto de descriptores de fichero de la instancia de `epoll`:

```bash
epoll_ctl(8, EPOLL_CTL_ADD, 4, {events=EPOLLIN, data={u32=0, u64=0}}) = 0
```

El programa del espacio de usuario utiliza `epoll_pwait()` para esperar hasta que haya datos disponibles en el búfer circular. Esta llamada solo devuelve cuando hay datos disponibles:

```bash
epoll_pwait(8, [{events=EPOLLIN, data={u32=0, u64=0}}], 1, -1, NULL, 8) = 1
```

Por supuesto, si escribes código utilizando un marco como BCC (o _libbpf_, o cualquier otra biblioteca que presentaré más adelante en este libro), en realidad no necesitas conocer estos detalles de bajo nivel, como por ejemplo cómo obtiene información tu aplicación del espacio de usuario desde el núcleo a través del búfer perf o el búfer circular. Espero que te resulte interesante echar un vistazo entre bastidores para comprender cómo funcionan estas cosas.

Sin embargo, es muy probable que te encuentres escribiendo código que acceda a mapas desde el espacio de usuario, y ver ejemplos de cómo hacerlo puede serte útil. Antes en este capítulo utilicé `bpftool` para examinar el contenido del mapa `config`. Dado que es una herramienta que se ejecuta en el espacio de usuario, utilicemos `strace` para ver las llamadas al sistema que realiza para recuperar esta información.

## Leer información de un mapa

El siguiente comando muestra un extracto de las llamadas al sistema `bpf()` que realiza `bpftool` al leer el contenido del mapa `config`:

```bash
$ strace -e bpf bpftool map dump name config
```

Como verás, la secuencia consta principalmente de dos pasos:

- Recorrer todos los mapas buscando el mapa llamado `config`.
- Si se encuentra un mapa coincidente, recorrer todos los elementos de ese mapa.

### Buscar un mapa

La salida empieza con una serie de llamadas similares que se repiten, porque `bpftool` recorre todos los mapas buscando `config`:

```bash
bpf(BPF_MAP_GET_NEXT_ID, {start_id=0,...}, 12) = 0 # 1
bpf(BPF_MAP_GET_FD_BY_ID, {map_id=48...}, 12) = 3 # 2
bpf(BPF_OBJ_GET_INFO_BY_FD, {info={bpf_fd=3, ...}}, 16) = 0 # 3

bpf(BPF_MAP_GET_NEXT_ID, {start_id=48, ...}, 12) = 0 # 4
bpf(BPF_MAP_GET_FD_BY_ID, {map_id=116, ...}, 12) = 3
bpf(BPF_OBJ_GET_INFO_BY_FD, {info={bpf_fd=3...}}, 16) = 0
```

1. `BPF_MAP_GET_NEXT_ID` obtiene el ID del siguiente mapa después del `start_id` especificado.
2. `BPF_MAP_GET_FD_BY_ID` devuelve el descriptor de fichero del ID de mapa especificado.
3. `BPF_OBJ_GET_INFO_BY_FD` recupera la información del objeto referenciado por el descriptor de fichero (en este ejemplo, el mapa). Esta información incluye el nombre, para que `bpftool` pueda comprobar si es el mapa que está buscando.
4. Repite la secuencia para obtener el ID del siguiente mapa después del mapa del paso 1.

Para cada mapa cargado en el núcleo existe un conjunto de estas tres llamadas al sistema, y también verás que los valores utilizados para `start_id` y `map_id` coinciden con los ID de estos mapas. Cuando no hay más mapas que ver, el patrón repetido termina, momento en el que `BPF_MAP_GET_NEXT_ID` devuelve un valor `ENOENT`, como se muestra a continuación:

```bash
bpf(BPF_MAP_GET_NEXT_ID, {start_id=133,...}, 12) = -1 ENOENT (No such file or directory)
```

Si se encuentra un mapa coincidente, `bpftool` guarda su descriptor de fichero para poder leer los elementos desde ese mapa.

### Leer los elementos de un mapa

En este punto, `bpftool` tiene una referencia de descriptor de fichero al mapa que debe leer. Veamos la secuencia de llamadas al sistema que lee esta información:

```bash
bpf(BPF_MAP_GET_NEXT_KEY, {map_fd=3, key=NULL, # 1
next_key=0xaaaaf7a63960}, 24) = 0
bpf(BPF_MAP_LOOKUP_ELEM, {map_fd=3, key=0xaaaaf7a63960, # 2
value=0xaaaaf7a63980, flags=BPF_ANY}, 32) = 0
[{ # 3
    "key": 0,
    "value": {
        "message": "Hey root!"
    }
bpf(BPF_MAP_GET_NEXT_KEY, {map_fd=3, key=0xaaaaf7a63960, # 4
next_key=0xaaaaf7a63960}, 24) = 0
bpf(BPF_MAP_LOOKUP_ELEM, {map_fd=3, key=0xaaaaf7a63960,
value=0xaaaaf7a63980, flags=BPF_ANY}, 32) = 0
    },{
        "key": 501,
        "value": {
            "message": "Hi user 501!"
        }
bpf(BPF_MAP_GET_NEXT_KEY, {map_fd=3, key=0xaaaaf7a63960, # 5
next_key=0xaaaaf7a63960}, 24) = -1 ENOENT (No such file or directory)
    } # 6
]
+++ exited with 0 +++
```

1. En primer lugar, la aplicación necesita encontrar una clave válida en el mapa. Lo hace mediante `BPF_MAP_GET_NEXT_KEY` en la llamada al sistema `bpf()`. El parámetro `key` es un puntero a la clave, y la llamada al sistema devolverá la siguiente clave válida *después* de esta clave. Al pasar un puntero NULL, la aplicación solicita la primera clave válida del mapa. El núcleo escribe la clave en la ubicación señalada por el puntero `next_key`.
2. Dada una clave, la aplicación solicita el valor asociado, que se escribirá en la posición de memoria señalada por `value`.
3. En este punto, `bpftool` ha obtenido el contenido del primer par clave-valor y escribe esa información en la pantalla.
4. Aquí, `bpftool` se desplaza a la siguiente clave del mapa, obtiene su valor y escribe este par clave-valor en la pantalla.
5. La siguiente llamada a `BPF_MAP_GET_NEXT_KEY` devuelve `ENOENT`, lo que indica que no quedan más entradas en el mapa.
6. Aquí, `bpftool` finaliza la salida en la pantalla y termina.

Ten en cuenta que aquí a `bpftool` se le asignó el descriptor de fichero `3`, que corresponde al mapa `config`. Es el mismo mapa al que _hello-buffer-config.py_ hacía referencia utilizando el descriptor de fichero `4`. Como ya mencioné antes, los descriptores de fichero son específicos de cada proceso.

El análisis del comportamiento de `bpftool` muestra cómo un programa del espacio de usuario recorre los mapas disponibles y los pares clave-valor almacenados en los mapas.

## Resumen

En este capítulo has visto cómo el código del espacio de usuario utiliza la llamada al sistema `bpf()` para cargar programas eBPF y mapas. Has visto cómo se crean programas y mapas utilizando los comandos `BPF_PROG_LOAD` y `BPF_MAP_CREATE`.

Has aprendido que el núcleo lleva la cuenta del número de referencias a los programas eBPF y a los mapas, y los libera cuando el recuento de referencias baja a cero. También has aprendido el concepto de fijar objetos BPF al sistema de ficheros y de utilizar enlaces BPF para crear referencias adicionales.

Has visto un ejemplo que demuestra cómo utilizar `BPF_MAP_UPDATE_ELEM` desde el espacio de usuario para crear entradas en un mapa. También existen comandos similares, `BPF_MAP_LOOKUP_ELEM` y `BPF_MAP_DELETE_ELEM`, para recuperar y eliminar valores de un mapa. También hay un comando `BPF_MAP_GET_NEXT_KEY`, para encontrar la siguiente clave existente en un mapa. Puedes utilizarlo para recorrer todas las entradas válidas.

Has visto un ejemplo en el que un programa del espacio de usuario utiliza `perf_event_open()` e `ioctl()` para adjuntar un programa eBPF a un evento kprobe. Para otros tipos de programas eBPF, el método de adjunción puede ser muy diferente, y algunos incluso utilizan la llamada al sistema `bpf()`. Por ejemplo, existe una llamada al sistema `bpf(BPF_PROG_ATTACH)` que se puede utilizar para adjuntar programas cgroup, y `bpf(BPF_RAW_TRACEPOINT_OPEN)` se utiliza para puntos de seguimiento brutos (consulta el ejercicio 5 al final de este capítulo).

También he demostrado cómo utilizar `BPF_MAP_GET_NEXT_ID`, `BPF_MAP_GET_FD_BY_ID` y `BPF_OBJ_GET_INFO_BY_FD` para localizar los mapas (y otros) objetos que mantiene el núcleo.

En este capítulo hay algunos comandos de `bpf()` que no se han tratado, pero lo que has visto aquí es suficiente para obtener una buena visión global.

También has visto cómo se cargan algunos datos BTF en el núcleo, y he mencionado que `bpftool` utiliza esa información para comprender el formato de las estructuras de datos, de modo que puede imprimirlas con un formato agradable. Todavía no he explicado cómo son los datos BTF, ni cómo se utilizan para hacer que los programas eBPF sean portables entre versiones del núcleo. Estos contenidos se presentarán en el próximo capítulo.

## Ejercicios

Si quieres explorar la llamada al sistema `bpf()` más a fondo, puedes probar algunas de estas cosas:

1. Confirma que el campo `insn_cnt` obtenido de la llamada al sistema `BPF_PROG_LOAD` coincide con el número de instrucciones que aparece en la salida al volcar con `bpftool` el bytecode eBPF traducido de ese programa. (Esto está documentado en [el manual de la llamada al sistema `bpf()`](https://man7.org/linux/man-pages/man2/bpf.2.html))

2. Ejecuta dos instancias del programa de ejemplo para tener dos mapas llamados `config`. Si ejecutas `bpftool map dump name config`, la salida incluirá información sobre dos mapas distintos y su contenido. Ejecuta este comando bajo `strace` y sigue el uso de los distintos descriptores de fichero en la salida de las llamadas al sistema. ¿Puedes ver dónde recupera la información sobre los mapas y dónde recupera los pares clave-valor almacenados en ellos?

3. Mientras el programa de ejemplo se está ejecutando, utiliza `bpftool map update` para modificar el mapa `config`. Utiliza `sudo -u username` para comprobar si estos cambios de configuración los adopta el programa eBPF.

4. Cuando _hello-buffer-config.py_ se esté ejecutando, utiliza `bpftool` para fijar el programa al sistema de ficheros BPF, como se muestra a continuación:

   ```bash
   bpftool prog pin name hello /sys/fs/bpf/hi
   ```

   Salir del programa que se está ejecutando y utilizar `bpftool prog list` para comprobar si el programa `hello` sigue cargado en el núcleo. Puedes usar `rm /sys/fs/bpf/hi` para eliminar el pin y limpiar el enlace.

5. En comparación con adjuntar a un kprobe, adjuntar a un punto de seguimiento bruto a nivel de llamada al sistema es mucho más sencillo, porque solo implica una llamada al sistema `bpf()`. Prueba a utilizar la macro `RAW_TRACEPOINT_PROBE` de BCC para convertir _hello-buffer-config.py_ en un programa adjunto a un punto de seguimiento bruto `sys_enter` (si completaste el ejercicio del capítulo 2, ya tienes un programa adecuado que puedes utilizar). En el código de Python no necesitas adjuntar el programa explícitamente, porque BCC se encargará de ello por ti. Al ejecutar este programa bajo `strace`, deberías ver una llamada al sistema parecida a la siguiente:

   ```bash
   bpf(BPF_RAW_TRACEPOINT_OPEN, {raw_tracepoint={name="sys_enter", prog_fd=6}}, 128) = 7
   ```

   El punto de seguimiento en el núcleo se llama `sys_enter`, y el programa eBPF con descriptor de fichero `6` se está adjuntando a él. A partir de ahora, cada vez que la ejecución en el núcleo llegue a ese punto de seguimiento, se activará el programa eBPF.

6. Ejecuta la aplicación opensnoop del [conjunto de *herramientas libbpf* de BCC](https://github.com/iovisor/bcc/tree/master/libbpf-tools). Esta herramienta configura algunos enlaces BPF, que puedes ver con bpftool como se muestra a continuación:

   ```bash
   $ bpftool link list
   116: perf_event prog 1849
           bpf_cookie 0
           pids opensnoop(17711)
   117: perf_event prog 1851
           bpf_cookie 0
           pids opensnoop(17711)
   ```

   Confirma que los ID de programa (en mi salida de ejemplo, 1849 y 1851) coinciden con la salida que lista los programas eBPF cargados:

   ```bash
   $ bpftool prog list
   ...
   1849: tracepoint name tracepoint__syscalls__sys_enter_openat
           tag 8ee3432dcd98ffc3 gpl run_time_ns 95875 run_cnt 121
           loaded_at 2023-01-08T15:49:54+0000 uid 0
           xlated 240B jited 264B memlock 4096B map_ids 571,568
           btf_id 710
           pids opensnoop(17711)
   1851: tracepoint name tracepoint__syscalls__sys_exit_openat
           tag 387291c2fb839ac6 gpl run_time_ns 8515669 run_cnt 120
           loaded_at 2023-01-08T15:49:54+0000 uid 0
           xlated 696B jited 744B memlock 4096B map_ids 568,571,569
           btf_id 710
           pids opensnoop(17711)
   ```

7. Mientras opensnoop se está ejecutando, prueba a fijar uno de los enlaces utilizando `bpftool link pin id 116 /sys/fs/bpf/mylink` (utiliza uno de los ID de enlace que viste en la salida de `bpftool link list`). Deberías ver que, incluso si terminas opensnoop, el enlace y el programa correspondiente siguen cargados en el núcleo.

8. Si saltas al código de ejemplo del capítulo 5, encontrarás una versión de _hello-buffer-config.py_ escrita utilizando la biblioteca _libbpf_. Esta biblioteca establece automáticamente un enlace BPF para el programa cargado en el núcleo. Utiliza `strace` para examinar las llamadas al sistema `bpf()` que realiza y busca la llamada al sistema `bpf(BPF_LINK_CREATE)`.

[^1]: Si quieres ver el conjunto completo de comandos BPF, puedes consultar la documentación en el fichero de cabecera _[linux/bpf.h](https://elixir.bootlin.com/linux/v6.10.3/source/include/uapi/linux/bpf.h#L96)_.
[^2]: BTF se introdujo en el núcleo 5.1, pero en algunas distribuciones de Linux se ha retroportado, como se muestra en [esta discusión](https://lists.iovisor.org/g/iovisor-dev/topic/which_is_oldest_linux_kernel/80980657?p=,,,20,0,0,0::recentpostdate%2Fsticky,,,20,0,0,80980657).
[^3]: Estas definiciones se encuentran en el tipo enum `bpf_attach_type` de _[linux/bpf.h](https://elixir.bootlin.com/linux/v6.10.7/source/include/uapi/linux/bpf.h#L1061)_.
[^4]: Te recuerdo que, para obtener más información, lee el artículo del blog de Andrii Nakryiko [«El búfer circular BPF»](https://nakryiko.com/posts/bpf-ringbuf/).
