# Capítulo 5. CO-RE, BTF y Libbpf

En el capítulo anterior te encontraste por primera vez con BTF (BPF Type Format, formato de tipos BPF). Este capítulo explica por qué existe y cómo utilizarlo para que los programas eBPF sean portables entre distintas versiones del núcleo. Es una pieza clave del enfoque de BPF de compilar una vez y ejecutar en todas partes (compile once-run everywhere, CO-RE), que resuelve el problema de la portabilidad de los programas eBPF entre versiones distintas del núcleo.

Muchos programas eBPF acceden a estructuras de datos del núcleo y el programador eBPF necesita incluir los ficheros de cabecera de Linux pertinentes para que su código eBPF pueda localizar correctamente los campos de esas estructuras de datos. Sin embargo, el núcleo de Linux está en desarrollo constante, lo que significa que las estructuras de datos internas pueden cambiar entre versiones del núcleo. Si cargas en una máquina con una versión distinta del núcleo un fichero objeto eBPF compilado en otra máquina, no se puede garantizar que las estructuras de datos sean las mismas. (En rigor, las definiciones de las estructuras de datos proceden de los ficheros de cabecera del núcleo y puedes elegir compilar a partir de un conjunto de ficheros de cabecera que puede ser distinto del utilizado para construir el núcleo que se ejecuta en la máquina actual. Para funcionar correctamente —sin el mecanismo CO-RE descrito en este capítulo—, los ficheros de cabecera del núcleo deben ser compatibles con el núcleo de la máquina de destino donde se ejecuta el programa eBPF).

El enfoque CO-RE supone un gran paso para resolver eficazmente el problema de la portabilidad. Permite que los programas eBPF incluyan la información sobre la disposición de las estructuras de datos en tiempo de compilación y ofrece un mecanismo para, en el momento de la ejecución en la máquina de destino, si la disposición de las estructuras de datos difiere, ajustar la forma de acceder a los campos. Siempre que el programa no acceda a campos o estructuras de datos que simplemente no existan en el núcleo de la máquina de destino, el programa se podrá portar entre versiones distintas del núcleo.

Antes de entrar en los detalles de cómo funciona CO-RE, veamos primero el enfoque que el proyecto BCC aplicó originalmente para la portabilidad del núcleo y comentemos por qué tuvo tanto éxito.

## El enfoque de portabilidad de BCC

En el capítulo 2 utilicé [BCC](https://github.com/iovisor/bcc) para mostrar el ejemplo básico de «Hello World» de un programa eBPF. El proyecto BCC fue el primer proyecto popular para implementar programas eBPF y ofrecía un marco tanto para el espacio de usuario como para el núcleo, relativamente accesible para quienes tienen poca experiencia con el núcleo. Para resolver la portabilidad entre núcleos, BCC adoptó el enfoque de compilar el código eBPF en tiempo de ejecución, en el propio ordenador de destino. Este enfoque presenta muchos problemas:

- La cadena de herramientas de compilación debe estar instalada en cada ordenador de destino en el que quieras ejecutar el código y los ficheros de cabecera del núcleo también deben estar instalados (por defecto, no siempre están presentes).
- Debes esperar a que termine la compilación antes de poder arrancar la herramienta, lo que puede significar un retraso de varios segundos cada vez que la arrancas.
- Si ejecutas la herramienta en un gran número de máquinas idénticas, repetir la compilación en cada máquina desperdicia recursos de cálculo.
- Algunos proyectos basados en BCC empaquetan su código fuente eBPF y su cadena de herramientas en imágenes de contenedor, lo que facilita la distribución a cada máquina. Pero esto no resuelve el problema de garantizar la presencia de los ficheros de cabecera del núcleo y, si en cada máquina se instalan varios de estos contenedores BCC, incluso puede significar una mayor duplicación.
- Los dispositivos embebidos pueden no disponer de recursos de memoria suficientes para ejecutar el paso de compilación.

Debido a estos problemas, si planeas empezar a desarrollar un nuevo proyecto eBPF importante, no recomiendo utilizar este enfoque heredado de BCC, sobre todo si planeas distribuirlo para que lo use otra gente. En este libro incluyo algunos ejemplos basados en BCC, porque es una buena manera de aprender los conceptos básicos de eBPF, especialmente porque el código de espacio de usuario en Python es muy compacto y fácil de leer. Si lo conoces bien y quieres hacer algo rápidamente, también es una buena opción. Pero no es el mejor enfoque para el desarrollo moderno de eBPF.

El enfoque CO-RE ofrece una mejor solución al problema de la portabilidad entre núcleos de los programas eBPF.

> Consejo
>
> El proyecto BCC en [github.com/iovisor/bcc](https://github.com/iovisor/bcc) contiene diversas herramientas de línea de comandos para observar todo tipo de información sobre el comportamiento de una máquina Linux. Las versiones originales, situadas en el directorio [tools](https://github.com/iovisor/bcc/tree/master/tools), están implementadas principalmente en Python utilizando este enfoque tradicional de portabilidad que he descrito en esta sección.
>
> En el directorio [libbpf-tools](https://github.com/iovisor/bcc/tree/master/libbpf-tools) de BCC encontrarás versiones actualizadas de estas herramientas escritas en C, que aprovechan _libbpf_ y CO-RE y no presentan ninguno de los problemas que acabo de enumerar. ¡Son un conjunto de utilidades muy útiles!

## Resumen de CO-RE

El enfoque CO-RE consta de varios elementos (parte de esta sección está adaptada de «What Is eBPF?», de Liz Rice. Una pequeña encuesta poco científica indica que la mayoría de la gente lo pronuncia igual que la palabra inglesa _core_, no como dos sílabas):

- _BTF_
  - [BTF](https://docs.kernel.org/bpf/btf.html) es un formato para expresar la disposición de las estructuras de datos y las firmas de función. En CO-RE se utiliza para determinar cualquier diferencia entre las estructuras utilizadas en tiempo de compilación y en tiempo de ejecución. BTF también lo utilizan herramientas como bpftool para volcar estructuras de datos en un formato legible para las personas. El núcleo de Linux es compatible con BTF desde la versión 5.4.
- Ficheros de cabecera del núcleo
  - El código fuente del núcleo de Linux incluye ficheros de cabecera que describen las estructuras de datos que utiliza y esos ficheros de cabecera pueden cambiar entre versiones de Linux. El programador eBPF puede optar por incluir ficheros de cabecera separados o bien, como verás en este capítulo, puede utilizar bpftool para generar desde el sistema en ejecución un fichero de cabecera llamado _vmlinux.h_, que contiene toda la información sobre las estructuras de datos del núcleo que un programa BPF pueda necesitar.
- Compatibilidad con el compilador
  - [El compilador Clang se mejoró](https://lists.llvm.org/pipermail/cfe-dev/2021-December/069635.html) para que, cuando compila un programa eBPF utilizando la opción **-g**, incluya las denominadas _reubicaciones CO-RE_ (CO-RE relocations), que se derivan de la información BTF que describe las estructuras de datos del núcleo. El compilador GCC también añadió compatibilidad CO-RE para el objetivo BPF en la [versión 12](https://gcc.gnu.org/gcc-12/changes.html).
- Bibliotecas que admiten la reubicación de estructuras de datos
  - Cuando un programa de espacio de usuario carga un programa eBPF en el núcleo, el enfoque CO-RE exige ajustar el bytecode para compensar las diferencias entre las estructuras de datos en tiempo de compilación y las de la máquina de destino en la que se va a ejecutar. Esto se basa en la información de reubicación CO-RE compilada en el objeto. Hay varias bibliotecas que pueden gestionar este problema: [libbpf](https://github.com/libbpf/libbpf) es la biblioteca original en C que incluye esta funcionalidad de reubicación, la biblioteca Cilium eBPF ofrece la misma funcionalidad a los programadores de Go y Aya ofrece lo mismo para Rust.
- Opcionalmente, un skeleton de BPF
  - Se puede generar automáticamente un skeleton a partir del fichero objeto BPF compilado, que contiene funciones cómodas que el código de espacio de usuario puede invocar para gestionar el ciclo de vida de los programas BPF, como cargarlos en el núcleo, adjuntarlos a eventos, etc. Si utilizas C para escribir el código de espacio de usuario, puedes utilizar el comando **bpftool gen skeleton** para generar ese skeleton. Estas funciones son abstracciones de un nivel superior, más cómodas para el desarrollador que utilizar directamente bibliotecas de bajo nivel como _libbpf_, _cilium/ebpf_, etc.

> Consejo
>
> Andrii Nakryiko escribió un [excelente artículo de blog](https://nakryiko.com/posts/bpf-portability-and-co-re/) que describe el contexto de CO-RE y explica cómo funciona y cómo utilizarlo. También escribió la [Guía de referencia de BPF CO-RE](https://nakryiko.com/posts/bpf-core-reference-guide/#bpf-core-read) canónica, así que si vas a escribir código tú mismo, asegúrate de leer esa guía. Su [guía de libbpf-bootstrap](https://nakryiko.com/posts/libbpf-bootstrap/), que construye una aplicación eBPF desde cero utilizando CO-RE + libbpf + skeletons, es otro contenido imprescindible.

Ahora que ya tienes una idea general de los elementos de CO-RE, empecemos explorando BTF para profundizar en cómo funcionan.

## Formato de tipos BPF (BPF Type Format)

La información BTF describe cómo se disponen en memoria las estructuras de datos y el código. Esta información puede tener varios usos diferentes.

### Casos de uso de BTF

El motivo principal para tratar BTF en el capítulo de CO-RE es que conocer las diferencias entre la disposición de las estructuras con la que se compila el programa eBPF y la disposición de las estructuras con las que se va a ejecutar permite hacer los ajustes adecuados cuando el programa se carga en el núcleo. Más adelante en este capítulo comentaré el proceso de reubicación, pero ahora consideremos otros usos de la información BTF.

Saber cómo se dispone una estructura y qué tipo tiene cada campo permite imprimir su contenido en un formato bonito y legible para las personas. Por ejemplo, desde el punto de vista del ordenador, una cadena es solo una serie de bytes, pero convertir esos bytes en caracteres facilita la comprensión de la cadena para las personas. Ya has visto ejemplos de este tipo en el capítulo anterior, donde **bpftool** utilizaba información BTF para formatear la salida de un volcado de un mapa.

La información BTF también incluye información de líneas y de funciones, que permite a **bpftool** intercalar el código fuente en la salida del volcado de un programa tras su traducción o compilación justo a tiempo, como viste en el capítulo 3. Cuando leas el capítulo 6 verás también cómo la información del código fuente se intercala con la salida del registro del verificador, que también procede de la información BTF.

Los bloqueos giratorios (spin locks) de BPF también necesitan información BTF. Un *bloqueo giratorio* sirve para impedir que dos núcleos de CPU accedan simultáneamente al mismo valor de un mapa. El bloqueo debe formar parte de la estructura del valor del mapa, como se muestra a continuación:

```c
struct my_value {
    ... <other fields>
    struct bpf_spin_lock lock;
... <other fields>
};
```

En el núcleo, un programa eBPF utiliza las funciones auxiliares **bpf_spin_lock()** y **bpf_spin_unlock()** para adquirir y liberar el bloqueo. Estas funciones auxiliares solo se pueden utilizar cuando la información BTF puede describir la posición del campo del bloqueo dentro de la estructura.

> Consejo
>
> La compatibilidad con los bloqueos giratorios se añadió en la versión 5.1 del núcleo. El uso de bloqueos giratorios tiene muchas restricciones: solo se pueden utilizar con mapas de tipo hash o array, y no se pueden utilizar en programas eBPF de tipo trazado o de filtrado de sockets. Lee el artículo de [lwn.net sobre la gestión de concurrencia en BPF](https://lwn.net/Articles/779120/) para obtener más información sobre los bloqueos giratorios.

Ahora que ya sabes por qué es útil la información BTF, veamos esto con más detalle con algunos ejemplos.

### Listar la información BTF con bpftool

Al igual que con los programas y los mapas, puedes utilizar la utilidad **bpftool** para mostrar información BTF. El siguiente comando enumera todos los datos BTF cargados en el núcleo:

```bash
bpftool btf list
1: name [vmlinux] size 5843164B
2: name [aes_ce_cipher] size 407B
3: name [cryptd] size 3372B
...
149: name <anon> size 4372B prog_ids 319 map_ids 103
        pids hello-buffer-co(7660)
155: name <anon> size 37100B
        pids bpftool(7784)
```

(Para abreviar, he omitido muchas entradas del resultado).

La primera entrada de la lista es **vmlinux**, que corresponde al fichero _vmlinux_ que mencioné antes y que guarda la información BTF sobre el núcleo que se está ejecutando en ese momento.

> Consejo
>
> Algunos de los ejemplos anteriores de este capítulo reutilizan programas del capítulo 4 y más adelante en este capítulo encontrarás un ejemplo nuevo, cuyo código fuente está en el directorio Chapter5 de [github.com/lizrice/learning-ebpf](https://github.com/lizrice/learning-ebpf).

Para obtener este ejemplo de salida ejecuté este comando mientras se ejecutaba el ejemplo **hello-buffer-config** del capítulo 4. Puedes ver la entrada que describe la información BTF que está utilizando ese proceso en la línea que empieza por **149:**:

```bash
149: name <anon> size 4372B prog_ids 319 map_ids 103
        pids hello-buffer-co(7660)
```

La información que nos aporta esta línea es:

- El ID de este bloque de información BTF es 149.
- Es un bloque anónimo de información BTF de aproximadamente 4 KB.
- Lo utilizan un programa BPF con **prog_id 319** y un mapa BPF con **map_id 103**.
- También lo utiliza el proceso con ID 7660 (que se muestra entre paréntesis), que ejecuta el fichero ejecutable **hello-buffer-config** (cuyo nombre se ha truncado a 15 caracteres).

Estos identificadores de programas, mapas y BTF coinciden con la siguiente salida de **bpftool** sobre el programa llamado **hello** de **hello-buffer-config**:

```bash
bpftool prog show name hello
319: kprobe name hello tag a94092da317ac9ba gpl
        loaded_at 2022-08-28T14:13:35+0000 uid 0
        xlated 400B jited 428B memlock 4096B map_ids 103,104
        btf_id 149
        pids hello-buffer-co(7660)
```

La única aparente discrepancia entre estos dos conjuntos de información es que el programa hace referencia a un **map_id, 104** adicional. Es el mapa del búfer de eventos perf, que no utiliza información BTF; por tanto, no aparece en la salida relacionada con BTF.

Al igual que bpftool puede volcar el contenido de programas y mapas, también se puede utilizar para ver la información de tipos BTF contenida en un bloque de datos.

### Tipos BTF

Una vez conocido el ID de la información BTF, puedes inspeccionar su contenido con el comando **bpftool btf dump id \<id\>**. Cuando ejecuté este programa con el ID 149 que había obtenido antes, obtuve 69 líneas de salida, cada una de las cuales es una definición de tipo. Solo describiré las primeras líneas, lo que debería darte una buena idea de cómo interpretar el resto. La información BTF de las primeras líneas está relacionada con el mapa hash de configuración, definido en el código fuente como sigue:

```c
struct user_msg_t {
    char message[12];
};
BPF_HASH(config, u32, struct user_msg_t);
```

El tipo de clave de esa tabla hash es **u32** y el tipo de valor es la estructura **user_msg_t**. Esa estructura contiene un campo **message** de 12 bytes. Veamos cómo se definen estos tipos en la información BTF correspondiente.

Las tres primeras líneas de la salida BTF son las siguientes:

```bash
[1] TYPEDEF 'u32' type_id=2
[2] TYPEDEF '__u32' type_id=3
[3] INT 'unsigned int' size=4 bits_offset=0 nr_bits=32 encoding=(none)
```

El número entre corchetes al comienzo de cada línea es el ID del tipo (así, la primera línea, que empieza por **[1]**, define el **type_id 1**, y así sucesivamente). Veamos estos tres tipos con más detalle:

- El tipo 1 define un tipo llamado u32, cuyo tipo está definido por el **type_id 2**, es decir, el tipo definido en la línea que empieza por [2]. Como ya sabes, el tipo de la clave de la tabla hash es u32.
- El tipo 2 se llama **\_\_u32** y su tipo está definido por el **type_id 3**.
- El tipo 3 es un tipo entero llamado **unsigned int**, de 4 bytes de longitud.

Estos tres tipos son sinónimos del tipo entero sin signo de 32 bits. En C, la longitud de los enteros depende de la plataforma, por lo que Linux define tipos como **u32** para definir explícitamente enteros de una longitud determinada. En la plataforma nativa, **u32** corresponde a un entero sin signo. El código de espacio de usuario que haga referencia a ellos debería utilizar el sinónimo con prefijo de guion bajo, como **\_\_u32**.

Los siguientes tipos de la salida BTF son los siguientes:

```bash
[4] STRUCT 'user_msg_t' size=12 vlen=1
        'message' type_id=6 bits_offset=0
[5] INT 'char' size=1 bits_offset=0 nr_bits=8 encoding=(none)
[6] ARRAY '(anon)' type_id=5 index_type_id=7 nr_elems=12
[7] INT '__ARRAY_SIZE_TYPE__' size=4 bits_offset=0 nr_bits=32 encoding=(none)
```

Estos están relacionados con la estructura **user_msg_t** utilizada para los valores del mapa **config**:

- El tipo 4 es la propia estructura **user_msg_t**, de 12 bytes en total. Contiene un campo llamado **message**, definido por el tipo 6. El campo **vlen** indica cuántos campos hay en esta definición.
- El tipo 5 se llama **char** y es un entero de 1 byte: exactamente la definición que un programador de C espera del tipo «char».
- El tipo 6 define el tipo del campo **message** como un array de 12 elementos. El tipo de cada elemento es el 5 (un carácter) y el índice del array es el tipo 7.
- El tipo 7 es un entero de 4 bytes.

Con estas definiciones puedes conocer por completo la disposición de la estructura **user_msg_t** en la memoria, como se muestra en la figura 5-1.

![](./figure-5-1.png)

_Figura 5-1. La estructura **user_msg_t** ocupa 12 bytes de memoria_

Hasta ahora, el **bits_offset** de todas las entradas está fijado en 0, pero la siguiente línea de salida corresponde a una estructura que contiene varios campos:

```bash
[8] STRUCT '____btf_map_config' size=16 vlen=2
        'key' type_id=1 bits_offset=0
        'value' type_id=4 bits_offset=32
```

Esta es la definición de la estructura del par clave-valor almacenado en el mapa llamado **config**. No definí este tipo **btf_map_config** en el código fuente, pero lo generó BCC. El tipo de la clave es **u32** y el valor es la estructura **user_msg_t**. Estos corresponden a los tipos 1 y 4 que viste antes.

Otra parte importante de la información BTF sobre esta estructura es que el campo de valor empieza a los 32 bits del comienzo de la estructura. Esto tiene todo el sentido, porque se necesitan los primeros 32 bits para guardar el campo de clave.

> Consejo
>
> En C, los campos de una estructura se alinean automáticamente con los límites, por lo que no puedes limitarte a suponer que un campo va siempre justo después del anterior en la memoria. Por ejemplo, considera esta estructura:
>
> ```c
> struct something {
>     char letter;
>     u64 number;
> }
> ```
>
> Tras el campo **letter** y antes del campo **number** habrá 7 bytes de memoria sin usar, para alinear el **number** de 64 bits en una posición de memoria divisible por 8.
>
> En algunos casos se puede activar el empaquetado del compilador para evitar este espacio sin usar, pero normalmente reduce el rendimiento y, al menos según mi experiencia, hacerlo es poco habitual. Más a menudo, el programador de C diseña manualmente las estructuras para aprovechar el espacio con eficacia.

### Mapas con información BTF

Acabas de ver la información BTF relacionada con un mapa. Ahora veamos cómo se pasan estos datos BTF al núcleo al crear un mapa.

En el capítulo 4 viste que los mapas se crean utilizando la llamada al sistema **bpf(BPF_MAP_CREATE)**. Esta necesita una estructura **bpf_attr** como parámetro, [definida en el núcleo](https://elixir.bootlin.com/linux/v5.19.17/source/include/uapi/linux/bpf.h#L1273) como sigue (omito algunos detalles):

```c
struct { /* anonymous struct used by BPF_MAP_CREATE command */
    __u32    map_type;    /* one of enum bpf_map_type */
    __u32    key_size;    /* size of key in bytes */
    __u32    value_size;    /* size of value in bytes */
    __u32    max_entries;    /* max number of entries in a map */
    ...
    char    map_name[BPF_OBJ_NAME_LEN];
    ...
    __u32    btf_fd;        /* fd pointing to a BTF type data */
    __u32    btf_key_type_id;    /* BTF type_id of the key */
    __u32    btf_value_type_id;    /* BTF type_id of the value */
    ...
};
```

Antes de la introducción de BTF, los campos **btf\_\*** no existían en la estructura **bpf_attr** y el núcleo no conocía la estructura de la clave ni del valor. Los campos key_size y value_size definen cuánta memoria necesitan, pero solo se trataban como un número determinado de bytes. Al pasar además la información BTF que define los tipos de la clave y el valor, el núcleo puede comprenderlos en detalle y utilidades como bpftool pueden recuperar la información de tipos para imprimirla de forma bonita, como se describió antes. Sin embargo, cabe señalar que la clave y el valor se pasan por separado mediante **type_id** BTF distintos. La estructura **btf_map_config** que acabas de ver definida no la utiliza el núcleo para la definición del mapa; solo la utiliza BCC en el espacio de usuario.

### Datos BTF de funciones y prototipos de función

Hasta ahora, los datos BTF de este ejemplo de salida están relacionados con tipos de datos, pero los datos BTF también contienen información sobre funciones y prototipos de función. A continuación se muestra la información que describe la función **hello** en el mismo bloque de datos BTF:

```bash
[31] FUNC_PROTO '(anon)' ret_type_id=23 vlen=1
        'ctx' type_id=10
[32] FUNC 'hello' type_id=31 linkage=static
```

En el tipo 32 puedes ver que la función llamada hello se define con el tipo definido en la línea anterior. Es un prototipo de función, que devuelve un valor de tipo ID 23 y toma un parámetro (**vlen=1**) llamado **ctx**, de tipo ID 10. Para completarlo, estas son las definiciones de estos tipos de la salida anterior:

```bash
[10] PTR '(anon)' type_id=0

[23] INT 'int' size=4 bits_offset=0 nr_bits=32 encoding=SIGNED
```

El tipo 10 es un puntero anónimo, de tipo por defecto 0, que no se incluye explícitamente en la salida BTF, pero se define como un puntero a void. (Consulta la documentación del núcleo en [https://docs.kernel.org/bpf/btf.html#type-encoding](https://docs.kernel.org/bpf/btf.html#type-encoding)).

El valor de retorno del tipo 23 es un entero de 4 bytes, y **encoding=SIGNED** indica que es un entero con signo; es decir, puede tener valores positivos o negativos. Esto corresponde a la definición de la función en el código fuente de _hello-buffer-config.py_, como se muestra a continuación:

```c
int hello(void *ctx)
```

Hasta ahora, los ejemplos de información BTF que he mostrado proceden de enumerar el contenido de un bloque de datos BTF. Veamos cómo obtener la información BTF relacionada con un mapa o un programa concretos.

### Inspeccionar los datos BTF de un mapa y de un programa

Si quieres inspeccionar los tipos BTF asociados a un mapa concreto, bpftool puede ayudarte a hacerlo fácilmente. Por ejemplo, esta es la salida del mapa **config**:

```bash
bpftool btf dump map name config
[1] TYPEDEF 'u32' type_id=2
[4] STRUCT 'user_msg_t' size=12 vlen=1
    'message' type_id=6 bits_offset=0
```

Del mismo modo, puedes utilizar **bpftool btf dump prog \<prog Identity\>** para inspeccionar la información BTF relacionada con un programa concreto. Para más detalles, consulta el [manual](https://manpages.ubuntu.com/manpages/jammy/man8/bpftool-btf.8.html).

> Consejo
>
> Si quieres conocer mejor cómo se generan y deduplican los datos de tipos BTF, Andrii Nakryiko escribió otro excelente [artículo de blog](https://nakryiko.com/posts/btf-dedup/) sobre este tema.

A estas alturas deberías comprender el formato con el que BTF describe estructuras de datos y funciones. Un programa eBPF escrito en C necesita ficheros de cabecera que definan tipos y estructuras. Veamos lo fácil que es generar un fichero de cabecera para cualquier tipo de datos del núcleo que un programa eBPF pueda necesitar.

## Generar el fichero de cabecera del núcleo

Si ejecutas **bpftool btf list** en un núcleo compatible con BTF, verás muchos bloques de datos BTF preexistentes, como se muestra a continuación:

```bash
$ bpftool btf list
1: name [vmlinux] size 5842973B
2: name [aes_ce_cipher] size 407B
3: name [cryptd] size 3372B
...
```

El primer elemento de esta lista tiene ID 1, se llama **vmlinux** y es la información BTF sobre todos los tipos de datos, estructuras y definiciones de función utilizados por el núcleo que se ejecuta en este ordenador (virtual). (El núcleo debe haberse construido con la opción **CONFIG_DEBUG_INFO_BTF** activada).

Un programa eBPF necesita las definiciones de cualquier estructura de datos y tipo del núcleo a los que haga referencia. Antes de la llegada de CO-RE, normalmente tenías que averiguar en cuáles de los muchos ficheros de cabecera separados del código fuente del núcleo de Linux estaba la definición de la estructura que te interesaba, pero ahora hay una manera más sencilla, porque las herramientas compatibles con BTF pueden generar un fichero de cabecera adecuado a partir de la información BTF incluida en el núcleo.

Ese fichero de cabecera se denomina normalmente _vmlinux.h_ y puedes generarlo con **bpftool**, como se muestra a continuación:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
```

Ese fichero define todos los tipos de datos del núcleo, por lo que incluir este _vmlinux.h_ generado en el código fuente de tu programa eBPF te proporciona las definiciones de cualquier estructura de datos de Linux que puedas necesitar. Cuando compiles el código fuente como fichero objeto eBPF, ese fichero objeto contendrá información BTF acorde con las definiciones del fichero de cabecera. Más adelante, cuando el programa se ejecute en el ordenador de destino, el programa de espacio de usuario que lo cargue en el núcleo lo ajustará según las diferencias entre la información BTF en tiempo de compilación y la información BTF del núcleo que se ejecuta en la máquina de destino.

Desde la versión 5.4 (¿cuál es la versión más antigua del núcleo de Linux compatible con BTF? Consulta [este enlace](https://lists.iovisor.org/g/iovisor-dev/message/1966)), la información BTF en forma del fichero _/sys/kernel/btf/vmlinux_ está incluida en el núcleo de Linux, pero también se pueden generar datos BTF en bruto que libbpf pueda utilizar para núcleos más antiguos. En otras palabras, si quieres ejecutar un programa eBPF compatible con CO-RE en una máquina de destino que aún no tenga información BTF, puedes proporcionar tú mismo los datos BTF para esa máquina. [BTFHub](https://github.com/aquasecurity/btfhub) ofrece información sobre cómo generar ficheros BTF, así como un repositorio de ficheros para diversas distribuciones de Linux.

> Consejo
>
> Si quieres profundizar en este tema, el repositorio BTFHub también incluye lecturas adicionales sobre [el funcionamiento interno de BTF](https://github.com/aquasecurity/btfhub/blob/main/docs/btfgen-internals.md).

A continuación, veamos cómo utilizar CO-RE para escribir programas eBPF portables entre núcleos.

## El programa eBPF CO-RE

Deberías recordar que los programas eBPF se ejecutan en el núcleo. Más adelante en este capítulo mostraré algo de código de espacio de usuario que interactuará con el código que se ejecuta en el núcleo, pero en esta sección me centraré en el lado del núcleo.

Como ya has visto, los programas eBPF se compilan a bytecode eBPF y, al menos en el momento de escribir esto, los compiladores compatibles con esta funcionalidad son Clang o gcc para compilar código C y el compilador de Rust. En el capítulo 10 comentaré algunas opciones para utilizar Rust, pero en este capítulo supongo que escribes en C y utilizas Clang junto con la biblioteca _libbpf_.

En el resto de este capítulo consideraremos una aplicación de ejemplo llamada _hello-buffer-config_. Es muy parecida al ejemplo _hello-buffer-config.py_ que utiliza el marco BCC del capítulo anterior, pero esta versión está escrita en C para utilizar _libbpf_ y CO-RE.

Si tienes código eBPF basado en BCC que quieres migrar a libbpf, consulta en el sitio web de Andrii Nakryiko la excelente y completa [guía](https://nakryiko.com/posts/bcc-to-libbpf-howto-guide/#bpf-code-conversion). BCC ofrece algunos atajos cómodos que funcionan de manera distinta a la forma de trabajar de _libbpf_; en cambio, _libbpf_ ofrece su propio conjunto de macros y funciones de biblioteca para facilitar las cosas al programador eBPF. Al mostrar este ejemplo señalaré algunas diferencias entre el enfoque de BCC y el de _libbpf_.

> Consejo
>
> Puedes encontrar el programa C eBPF de ejemplo que acompaña a esta sección en el directorio _chapter5_ del repositorio [github.com/lizrice/learning-ebpf](https://github.com/lizrice/learning-ebpf).

Primero veamos _hello-buffer-config.bpf.c_, que implementa el programa eBPF que se ejecuta en el núcleo. Más adelante en este capítulo te mostraré el código de espacio de usuario en _hello-buffer-config.c_, que carga el programa y muestra su salida, igual que hacía el código Python de la implementación BCC de este ejemplo en el capítulo 4.

Como cualquier programa C, un programa eBPF necesita incluir algunos ficheros de cabecera.

### Ficheros de cabecera

Las primeras líneas de _hello-buffer-config.bpf.c_ especifican los ficheros de cabecera que necesita:

```c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "hello-buffer-config.h"
```

Estos cinco ficheros son el fichero _vmlinux.h_, algunos ficheros de cabecera de _libbpf_ y un fichero de cabecera que escribí yo mismo para la aplicación. Veamos por qué este es el patrón típico de ficheros de cabecera que necesita un programa _libbpf_.

#### Información de cabecera del núcleo

Si estás escribiendo un programa eBPF que hace referencia a cualquier estructura o tipo de datos del núcleo, la opción más sencilla es incluir el fichero _vmlinux.h_ descrito antes en este capítulo. O bien, si de verdad quieres resolver este problema tú mismo, puedes incluir ficheros de cabecera separados procedentes del código fuente de Linux o definir los tipos manualmente en tu propio código. Si vas a utilizar cualquiera de las funciones auxiliares BPF de _libbpf_, necesitas incluir _vmlinux.h_ o _linux/types.h_ para obtener las definiciones de tipos como **u32**, **u64**, etc., a los que hace referencia el código fuente de las funciones auxiliares BPF.

El fichero _vmlinux.h_ procede de los ficheros de cabecera del código fuente del núcleo, pero no incluye los valores definidos en sus definiciones **#define**. Por ejemplo, si tu programa eBPF analiza paquetes Ethernet, quizá necesites definiciones de constantes que te indiquen qué protocolo contiene el paquete (por ejemplo, **0x0800** indica que es un paquete IP, o **0x0806** indica un paquete ARP). Si no incluyes el [fichero _if_ether.h_](https://elixir.bootlin.com/linux/v5.19.4/source/include/uapi/linux/if_ether.h#L52) que define estos valores para el núcleo, tendrás que copiar una serie de valores constantes en tu propio código. Yo no necesité definir estos valores en _hello-buffer-config_, pero verás otro ejemplo relacionado en el capítulo 8.

#### Ficheros de cabecera de libbpf

Para utilizar cualquier función auxiliar BPF en tu código eBPF, necesitas incluir los ficheros de cabecera de libbpf que proporcionan sus definiciones.

> Consejo
>
> Una cosa que puede resultar algo confusa acerca de _libbpf_ es que no es solo una biblioteca de espacio de usuario. Te encontrarás incluyendo ficheros de cabecera de _libbpf_ tanto en el espacio de usuario como en el código C eBPF.

En el momento de escribir esto solemos ver proyectos eBPF que incluyen _libbpf_ como submódulo y lo construyen/instalan desde el código fuente: así lo hice yo en el repositorio con los recursos de ejemplo de este libro. Si lo incluyes como submódulo, solo necesitas ejecutar **make install** en el directorio _libbpf/src_. Creo que en un futuro próximo _libbpf_ estará ampliamente disponible como paquete en las distribuciones habituales de Linux, sobre todo ahora que *libbpf* ha alcanzado el hito de la [versión 1.0](https://nakryiko.com/posts/libbpf-v1/).

#### Fichero de cabecera para la aplicación

Es habitual disponer de un fichero de cabecera para la aplicación que defina cualquier estructura utilizada tanto por la parte de espacio de usuario como por la parte eBPF de la aplicación. En mi ejemplo, el fichero de cabecera _hello-buffer-config.h_ define la estructura **data_t**, que utilizo para pasar los datos de eventos desde el programa eBPF al espacio de usuario. Es casi idéntica a la estructura que viste en la versión BCC de este código, como se muestra a continuación:

```c
struct data_t {
   int pid;
   int uid;
   char command[16];
   char message[12];
   char path[16];
};
```

La única diferencia con la versión que viste antes es que añadí un campo llamado **path**.

El motivo de poner esta definición de estructura en un fichero de cabecera separado es que también voy a hacerle referencia desde el código de espacio de usuario en _hello-buffer-config.c_. En la versión BCC, el código del núcleo y el de espacio de usuario están definidos en un único fichero, y BCC hace cierto trabajo entre bastidores para poner esa estructura a disposición del código Python de espacio de usuario.

### Definición de los mapas

Después de incluir los ficheros de cabecera, las siguientes líneas del código fuente de _hello-buffer-config.bpf.c_ definen las estructuras utilizadas para los mapas, como se muestra a continuación:

```c
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} output SEC(".maps");

struct user_msg_t {
   char message[12];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);
    __type(value, struct user_msg_t);
} my_config SEC(".maps");
```

¡Esto necesita más líneas de código que las que necesité en el ejemplo BCC equivalente! Con BCC, el mapa llamado config se creaba con la siguiente macro:

```c
BPF_HASH(config, u64, struct user_msg_t);
```

Cuando no utilizas BCC, esa macro no está disponible, así que en C debes escribirla a mano. Verás que utilicé **\_\_uint** y **\_\_type**. Junto con **\_\_array**, están definidas en [bpf/bpf_helpers_def.h](https://elixir.bootlin.com/linux/v5.19.17/source/tools/lib/bpf/bpf_helpers.h), como sigue:

```c
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define __array(name, val) typeof(val) *name[]
```

En un programa basado en _libbpf_, estas macros parecen ser convencionales, y creo que facilitan la lectura de las definiciones de mapas.

> Consejo
>
> El nombre «config» entra en conflicto con una definición de _vmlinux.h_, así que en este ejemplo renombré el mapa a «my_config».

### Secciones del programa eBPF

Utilizar libbpf exige que cada programa eBPF se marque con la macro **SEC()** para definir el tipo de programa, como se muestra a continuación:

```c
SEC("kprobe")
```

Esto produce en el objeto ELF compilado una sección llamada **kprobe**, de modo que _libbpf_ sabe que debe cargarlo como **BPF_PROG_TYPE_KPROBE**. En el capítulo 7 comentaremos más a fondo los distintos tipos de programa.

Según el tipo de programa, también puedes utilizar el nombre de la sección para especificar a qué evento se adjuntará el programa. La biblioteca _libbpf_ utilizará esta información para configurar la adjunción automáticamente, en lugar de obligarte a hacerlo de forma explícita en tu código de espacio de usuario. Por ejemplo, para adjuntar automáticamente en un ordenador basado en la arquitectura ARM a la sonda kprobe de la llamada al sistema **execve**, puedes especificar la siguiente sección:

```c
SEC("kprobe/__arm64_sys_execve")
```

Esto exige que conozcas el nombre de la función de la llamada al sistema en esa arquitectura (o que lo averigües consultando el fichero _/proc/kallsyms_ del ordenador de destino, que enumera todos los símbolos del núcleo, incluidos los nombres de las funciones). Sin embargo, **libbpf** puede facilitar mucho el desarrollo gracias al nombre de sección **k(ret)syscall**, que indica al cargador que adjunte automáticamente a la sonda kprobe para la función específica de la arquitectura:

```c
SEC("ksyscall/execve")
```

> Consejo
>
> En la [documentación de _libbpf_](https://libbpf.readthedocs.io/en/latest/program_types.html) se enumeran los nombres y formatos de sección válidos. En el pasado, los requisitos sobre los nombres de sección eran mucho más laxos, así que puedes encontrarte con programas eBPF escritos antes de _libbpf 1.0_ cuyos nombres de sección no coinciden con el conjunto válido. ¡No dejes que te confundan!

La definición de la sección declara dónde debe adjuntarse el programa eBPF y a continuación viene el propio programa. Como antes, el propio programa eBPF se escribe como una función C. En el código de ejemplo se llama **hello()** y es muy parecida a la función **hello()** que viste en el capítulo 4. Veamos las diferencias entre la versión anterior y esta:

```c
SEC("ksyscall/execve")
// Utilicé la macro BPF_KPROBE_SYSCALL definida en libbpf, que facilita el acceso por nombre a los parámetros de la llamada al sistema. Para execve(), el primer parámetro es la ruta del programa que se va a ejecutar. El nombre del programa eBPF es hello.
int BPF_KPROBE_SYSCALL(hello, const char *pathname)
{
   struct data_t data = {};
   struct user_msg_t *p;

   data.pid = bpf_get_current_pid_tgid() >> 32;
   data.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;

   bpf_get_current_comm(&data.command, sizeof(data.command));
   // Como la macro hace tan fácil acceder al parámetro pathname de execve(), lo incluí en los datos enviados a la salida del búfer perf. Ten en cuenta que copiar memoria requiere utilizar una función auxiliar BPF.
   bpf_probe_read_user_str(&data.path, sizeof(data.path), pathname);

   // Aquí, bpf_map_lookup_elem() es la función auxiliar BPF que busca el valor en el mapa para una clave dada. El equivalente en BCC es p = my_config.lookup(&data.uid). Antes de pasar el código C al compilador, BCC reescribía esta función utilizando la función subyacente bpf_map_lookup_elem(). Cuando utilizas libbpf, el código no se reescribe antes de compilar, por lo que debes utilizar la función auxiliar directamente. (El preprocesado habitual de C permite hacer cosas como #define, pero no existe ninguna reescritura especial como la de BCC.)
   p = bpf_map_lookup_elem(&my_config, &data.uid);
   if (p != 0) {
      bpf_probe_read_kernel_str(&data.message, sizeof(data.message), p->message);
   } else {
      bpf_probe_read_kernel_str(&data.message, sizeof(data.message), message);
   }

   // Este es otro ejemplo similar, en el que utilicé directamente la función auxiliar bpf_perf_event_output(), para la que BCC me ofrecía la función equivalente cómoda: output.perf_submit(ctx, &data, sizeof(data)).
   bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
   return 0;
}
```

La única diferencia es que, en la versión BCC, definí la cadena de mensaje como una variable local dentro de la función **hello()**. BCC no admitía variables globales (al menos en el momento de escribir esto). En esta versión la definí como variable global, como sigue:

```c
char message[12] = "Hello World";
```

En _chapter4/hello-buffer-config.py_, la definición de la función **hello** es bastante distinta, como se muestra a continuación:

```c
int hello(void *ctx)
```

La macro **BPF_KPROBE_SYSCALL** es una de las cómodas macros añadidas en _libbpf_ que mencioné. No tienes por qué utilizar la macro, pero facilita el desarrollo. Hace todo el trabajo pesado proporcionando parámetros con nombre para todos los parámetros pasados a la llamada al sistema. En este ejemplo proporciona un parámetro **pathname** que apunta a una cadena que contiene la ruta del fichero ejecutable que se va a ejecutar, el primer parámetro de la llamada al sistema **execve()**.

Si te fijas bien, quizá observes que la variable **ctx** no está definida explícitamente en el código fuente de mi _hello-buffer-config.bpf.c_, pero aun así pude utilizarla al enviar datos al búfer perf de **output**, como sigue:

```c
bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
```

La variable **ctx** sí existe, oculta en la definición de la macro **BPF_KPROBE_SYSCALL** dentro de [bpf/bpf_tracing.h](https://elixir.bootlin.com/linux/v5.19.17/source/tools/lib/bpf/bpf_tracing.h#L516) de _libbpf_, donde también puedes encontrar algunos comentarios relacionados. Utilizar una variable no definida explícitamente puede resultar algo confuso, pero poder acceder a ella es muy útil.

### Acceso a la memoria con CO-RE

Los programas eBPF para trazado acceden a la memoria de forma limitada mediante las funciones auxiliares BPF de la serie **bpf*probe_read*\*()** (los programas eBPF que procesan paquetes de red no pueden utilizar esta función auxiliar, solo pueden acceder a la memoria del paquete de red). (También existe una función auxiliar bpf_probe_write_user(), pero solo sirve [«con fines experimentales»](https://man7.org/linux/man-pages/man7/bpf-helpers.7.html)). El problema es que, como verás en el capítulo siguiente, el verificador de eBPF normalmente no te permite leer memoria simplemente mediante un puntero como harías en C (por ejemplo, **x = p->y**). (Esto está permitido en ciertos tipos de programa habilitados para BTF, como **tp_btf**, **fentry** y **fexit**).

La biblioteca _libbpf_ ofrece envoltorios CO-RE en torno a las funciones auxiliares **bpf*probe_read*\*()** para aprovechar la información BTF y hacer que las llamadas de acceso a la memoria sean portables entre distintas versiones del núcleo. A continuación se muestra un ejemplo de envoltorio definido en el [fichero de cabecera bpf_core_read.h](https://github.com/libbpf/libbpf/blob/master/src/bpf_core_read.h#L245):

```c
#define bpf_core_read(dst, sz, src)                        \
    bpf_probe_read_kernel(dst, sz, (const void *)__builtin_preserve_access_index(src))
```

Como puedes ver, **bpf_core_read()** llama directamente a **bpf_probe_read_kernel()**, la única diferencia es que envuelve el campo src con **\_\_builtin_preserve_access_index()**. Esto indica a Clang que emita elementos de reubicación CO-RE, junto con la instrucción eBPF que accede a esa dirección en la memoria.

> Consejo
>
> Esta instrucción **\_\_builtin_preserve_access_index()** es una extensión del código C «habitual»; añadirla a eBPF también requirió modificar el compilador Clang para que la admitiera y emitiera estos elementos de reubicación CO-RE. Las extensiones como esta son uno de los motivos por los que algunos compiladores de C no pueden (al menos por ahora) generar bytecode eBPF. Lee más sobre las modificaciones de Clang necesarias para admitir eBPF CO-RE en la [lista de correo de LLVM](https://lists.llvm.org/pipermail/cfe-dev/2021-December/069635.html).

Como verás más adelante en este capítulo, los elementos de reubicación CO-RE indican a _libbpf_ que reescriba las direcciones al cargar el programa eBPF en el núcleo, para tener en cuenta cualquier diferencia BTF. Si el desplazamiento de un campo dentro de su estructura en el código fuente es distinto en el núcleo de destino, la instrucción reescrita lo tendrá en cuenta.

La biblioteca _libbpf_ ofrece una macro **BPF_CORE_READ()** para que puedas escribir varias llamadas a **bpf_core_read()** en una sola línea, sin necesidad de escribir una llamada separada a la función auxiliar para cada desreferenciación de puntero. Por ejemplo, si quieres hacer algo como **d = a->b->c->d**, puedes escribir el siguiente código:

```c
struct b_t *b;
struct c_t *c;

bpf_core_read(&b, 8, &a->b);
bpf_core_read(&c, 8, &b->c);
bpf_core_read(&d, 8, &c->d);
```

Pero puedes utilizar una forma aún más compacta:

```c
d = BPF_CORE_READ(a, b, c, d);
```

Después, puedes leer desde el puntero d con la función auxiliar **bpf_probe_read_kernel()**. La [guía](https://nakryiko.com/posts/bcc-to-libbpf-howto-guide/#field-accesses) de Andrii lo describe muy bien.

### Definición de la licencia

Como ya aprendiste en el capítulo 3, los programas eBPF deben declarar su licencia. El código de ejemplo lo implementa así:

```c
char LICENSE[] SEC("license") = "Dual BSD/GPL";
```

Ahora ya has visto todo el código del ejemplo _hello-buffer-config.bpf.c_. Ahora vamos a compilarlo como fichero objeto.

## Compilar el programa eBPF como CO-RE

En el capítulo 3 viste un extracto del Makefile que compila C a bytecode eBPF. Analicemos en detalle las opciones utilizadas y veamos por qué son necesarias para un programa CO-RE/_libbpf_.

### Información de depuración

Debes pasar la opción **-g** a Clang para que incluya la información de depuración necesaria para BTF. Sin embargo, la opción -g también añade información de depuración DWARF al fichero objeto de salida, pero los programas eBPF no la necesitan, así que puedes reducir el tamaño del fichero objeto eliminándola ejecutando el siguiente comando:

```bash
llvm-strip -g <object file>
```

### Optimización

Clang necesita la opción de optimización **-O2** (nivel 2 o superior) para generar bytecode BPF que pase el verificador. Un ejemplo es que, por defecto, Clang emite **callx \<register\>** para llamar a funciones auxiliares, pero eBPF no admite la dirección de llamada desde un registro.

### Arquitectura de destino

Si utilizas determinadas macros definidas por _libbpf_, necesitas especificar la arquitectura de destino en tiempo de compilación. El fichero de cabecera de _libbpf_ _bpf/bpf_tracing.h_ define varias macros específicas de la plataforma, como **BPF_KPROBE** y **BPF_KPROBE_SYSCALL**, que utilicé en este ejemplo. La macro **BPF_KPROBE** se puede utilizar para programas eBPF que se adjuntan a sondas kprobe, y **BPF_KPROBE_SYSCALL** es la variante dedicada específicamente a las sondas kprobe de llamadas al sistema.

El parámetro de una sonda kprobe es una estructura **pt_regs**, que guarda una copia del contenido de los registros de la CPU. Como los registros son específicos de la arquitectura, la definición de la estructura **pt_regs** depende de la arquitectura sobre la que estés trabajando. Esto significa que, si quieres utilizar estas macros, también necesitas indicar al compilador cuál es la arquitectura de destino. Puedes hacerlo estableciendo **-D \_\_TARGET_ARCH\_(\$ARCH)**, donde **\$ARCH** es el nombre de la arquitectura, como arm64, amd64, etc.

Ten en cuenta también que, si no utilizas las macros, en cualquier caso necesitarás código específico de la arquitectura para acceder a la información de los registros de la sonda kprobe.

¡Quizá «compilar una vez *por arquitectura*, ejecutar en todas partes (compile once _per architecture_, run everywhere)» resulte un poco forzado!

### El Makefile

A continuación se muestran las instrucciones del Makefile de ejemplo utilizadas para compilar el objetivo CO-RE (tomadas del Makefile del directorio _chapter5_ del repositorio GitHub de este libro):

```makefile
hello-buffer-config.bpf.o: %.o: %.c
    clang \
        -target bpf \
        -D __TARGET_ARCH_$(ARCH) \
        -I/usr/include/$(shell uname -m)-linux-gnu \
        -Wall \
        -O2 -g \
        -c $< -o $@
    llvm-strip -g $@
```

Si utilizas el código de ejemplo, deberías poder construir el fichero objeto eBPF _hello-buffer-config.bpf.o_ (y su compañero ejecutable de espacio de usuario, que presentaré en breve) ejecutando **make** en el directorio _chapter5_. Inspeccionemos ese fichero objeto para ver si contiene información BTF.

### Información BTF en el fichero objeto

La [documentación del núcleo sobre BTF](https://www.kernel.org/doc/html/latest/bpf/btf.html#elf-file-format-interface) describe cómo se codifican los datos BTF en un fichero objeto ELF en dos partes: _.BTF_ (que contiene los datos y la información de cadenas) y _.BTF.ext_ (que abarca la información de funciones y de líneas). Puedes utilizar **readelf** para ver si estas secciones se han añadido al fichero objeto, como se muestra a continuación:

```bash
$ readelf -S hello-buffer-config.bpf.o | grep BTF
 [10] .BTF 				PROGBITS 		0000000000000000 	000002c0
 [11] .rel.BTF 			REL 			0000000000000000 	00000e50
 [12] .BTF.ext 			PROGBITS 		0000000000000000 	00000b18
 [13] .rel.BTF.ext 		REL 			0000000000000000 	00000ea0
```

La utilidad bpftool nos permite inspeccionar los datos BTF del fichero objeto, como se muestra a continuación:

```bash
bpftool btf dump file hello-buffer-config.bpf.o
```

El resultado es el mismo que obtienes al volcar la información BTF desde un programa o un mapa ya cargados, como viste antes en este capítulo.

Veamos cómo utilizar esta información BTF para permitir que el programa se ejecute en otra máquina con una versión distinta del núcleo y estructuras de datos distintas.

## Reubicaciones BPF (BPF Relocations)

La biblioteca _libbpf_ hace que un programa eBPF se adapte a la disposición de las estructuras de datos del núcleo de destino en el que se ejecuta, aunque esa disposición difiera de la del núcleo con el que se compiló el código. Para ello, _libbpf_ necesita la información de reubicación BPF CO-RE que Clang genera durante el proceso de compilación.

Puedes saber más sobre cómo funcionan las reubicaciones consultando la definición de **struct bpf_core_relo** en el fichero de cabecera [_linux/bpf.h_](https://elixir.bootlin.com/linux/v5.19.17/source/include/uapi/linux/bpf.h#L6711):

```c
struct bpf_core_relo {
    __u32 insn_off;
    __u32 type_id;
    __u32 access_str_off;
    enum bpf_core_relo_kind kind;
};
```

Los datos de reubicación CO-RE de un programa eBPF constan de una estructura por cada instrucción que necesita reubicarse. Supongamos que esa instrucción pone un registro con el valor de un campo dentro de una estructura. La estructura **bpf_core_relo** de esa instrucción (identificada por el campo **insn_off**) codifica el tipo BTF de esa estructura (campo **type_id**) e indica también cómo se accede al campo en relación con esa estructura (**access_str_off**).

Como acabas de ver, los datos de reubicación de las estructuras de datos del núcleo los genera Clang automáticamente y se codifican en el fichero objeto ELF. Puedes encontrar la siguiente línea cerca del comienzo del fichero _vmlinux.h_, que hace que Clang realice esta operación:

```c
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
```

El atributo **preserve_access_index** indica a Clang que genere reubicaciones BPF CO-RE para las definiciones de tipos. La parte **clang attribute push** indica que ese atributo debe aplicarse a todas las definiciones hasta el **clang attribute pop** que aparece al final del fichero. Esto significa que Clang genera información de reubicación para todos los tipos definidos en _vmlinux.h_.

Cuando cargas un programa BPF, puedes ver las reubicaciones que se producen utilizando **bpftool** y activando la información de depuración con la opción **-d**, como sigue:

```bash
bpftool -d prog load hello.bpf.o /sys/fs/bpf/hello
```

Esto produce una gran cantidad de salida, pero la parte relacionada con las reubicaciones es la siguiente:

```bash
libbpf: CO-RE relocating [24] struct user_pt_regs: found target candidate [205] struct user_pt_regs in [vmlinux]
libbpf: prog 'hello': relo #0: <byte_off> [24] struct user_pt_regs.regs[0] (0:0:0 @ offset 0)
libbpf: prog 'hello': relo #0: matching candidate #0 <byte_off> [205] struct user_pt_regs.regs[0] (0:0:0 @ offset 0)
libbpf: prog 'hello': relo #0: patched insn #1 (LDX/ST/STX) off 0 -> 0
```

En este ejemplo puedes ver que el type_id 24 de la información BTF del programa **hello** hace referencia a la estructura llamada **user_pt_regs**. La biblioteca _libbpf_ la ha emparejado con la estructura del núcleo (también llamada **user_pt_regs**), que tiene el type_id 205 en el conjunto de datos BTF de _vmlinux_. En la práctica, como compilé y cargué el programa en la misma máquina, las definiciones de tipos son idénticas, por lo que en este ejemplo el desplazamiento 0 desde el comienzo de la estructura se mantiene sin cambios y el «parcheo» de la instrucción n.º 1 tampoco lo modifica.

En muchas aplicaciones no querrás exigir a la usuaria o al usuario que ejecute **bpftool** para cargar un programa eBPF. En su lugar, necesitas incorporar esa funcionalidad en un programa dedicado de espacio de usuario y ofrecérselo como un fichero ejecutable. Consideremos cómo escribir este código de espacio de usuario.

## Código de espacio de usuario con CO-RE

Hay varios marcos distintos en diferentes lenguajes de programación que admiten CO-RE mediante la implementación de la reubicación al cargar un programa eBPF en el núcleo. En este capítulo mostraré código C utilizando _libbpf_; otras opciones incluyen los paquetes de Go _cilium/ebpf_ y _libbpfgo_, y Aya para Rust. En el capítulo 10 comentaré estas opciones con más detalle.

## La biblioteca Libbpf en el espacio de usuario

La biblioteca _libbpf_ es una biblioteca de espacio de usuario que puedes utilizar directamente si escribes la parte de espacio de usuario de tu aplicación en C. Si quieres, puedes utilizar esta biblioteca sin usar CO-RE. En el [excelente artículo de blog de Andrii Nakryiko sobre libbpf-bootstrap](https://nakryiko.com/posts/libbpf-bootstrap/#minimal-app) hay un ejemplo de este tipo.

La biblioteca ofrece funciones que envuelven **bpf()** y las llamadas al sistema relacionadas con las que te encontraste en el capítulo 4, para realizar operaciones como cargar un programa en el núcleo y adjuntarlo a eventos o acceder a información de mapas desde el espacio de usuario. El método más habitual y sencillo de utilizar estas abstracciones es el código skeleton de BPF generado automáticamente.

### Skeletons de BPF

Puedes utilizar **bpftool** para generar automáticamente código skeleton a partir de un fichero objeto eBPF existente en formato ELF, como sigue:

```bash
bpftool gen skeleton hello-buffer-config.bpf.o > hello-buffer-config.skel.h
```

Al consultar este fichero de cabecera skeleton verás que contiene las definiciones de estructura del programa eBPF y de los mapas, así como varias funciones cuyos nombres empiezan por **hello_buffer_config_bpf\_\_** (según el nombre del fichero objeto). Estas funciones gestionan el ciclo de vida del programa eBPF y de los mapas. No tienes por qué utilizar el código skeleton: si quieres, puedes llamar directamente a libbpf, pero el código generado automáticamente suele ahorrarte tiempo de escritura.

Al final del fichero skeleton generado verás una función llamada **hello_buffer_config_bpf\_\_elf_bytes**, que devuelve el contenido en bytes del fichero objeto ELF **hello-buffer-config.bpf.o**. Una vez generado el skeleton, ya no necesitamos ese fichero objeto. Puedes comprobarlo ejecutando **make** para generar el ejecutable hello-buffer-config y borrando después el fichero .o: el bytecode eBPF está contenido en el ejecutable.

> Consejo
>
> Si quieres, puedes utilizar la función de _libbpf_ **bpf_object\_\_open_file** para cargar el programa eBPF y los mapas desde un fichero ELF, en lugar de utilizar los bytes del fichero skeleton.

A continuación se muestra un resumen del código de espacio de usuario que utiliza el código skeleton generado para gestionar el ciclo de vida del programa eBPF y los mapas de este ejemplo. Para mayor claridad he omitido algunos detalles y la gestión de errores, pero puedes encontrar el código fuente completo en _chapter5/hello-buffer-config.c_.

```c
... [other #includes]
// Este fichero hace referencia al fichero de cabecera skeleton generado automáticamente, así como al fichero de cabecera que escribí manualmente para las estructuras de datos compartidas entre el código de espacio de usuario y el del núcleo.
#include "hello-buffer-config.h"
#include "hello-buffer-config.skel.h"
... [some callback functions]
int main()
{
    struct hello_buffer_config_bpf *skel;
    struct perf_buffer *pb = NULL;
    int err;

    // Este código configura una función de devolución de llamada que imprimirá cualquier mensaje de registro generado por libbpf.
    libbpf_set_print(libbpf_print_fn);
    // Aquí se crea una estructura skel, que representa todos los mapas y programas definidos en el bytecode ELF, y los carga en el núcleo.
    skel = hello_buffer_config_bpf__open_and_load();
...
    // El programa se adjunta automáticamente al evento correspondiente.
    err = hello_buffer_config_bpf__attach(skel);
...
    // Esta función crea una estructura para gestionar la salida del búfer perf.
    pb = perf_buffer__new(bpf_map__fd(skel->maps.output), 8, handle_event, lost_event, NULL, NULL);

...
    // Aquí se sondea el búfer perf de forma continua.
    while (true) {
    	err = perf_buffer__poll(pb, 100);
... }
    // Aquí está el código de limpieza.
    perf_buffer__free(pb);
    hello_buffer_config_bpf__destroy(skel);
    return -err;
}
```

Veamos algunas de estas etapas con más detalle.

#### Cargar el programa y el mapa en el núcleo

La primera llamada a una función generada automáticamente es:

```c
skel = hello_buffer_config_bpf__open_and_load();
```

Como su nombre indica, esta función abarca dos fases: abrir y cargar. La fase de «apertura» consiste en leer los datos ELF y convertir parte de ellos en estructuras que representan el programa eBPF y los mapas. La fase de «carga» carga esos mapas y programas en el núcleo, realizando las correcciones CO-RE necesarias.

Estas dos fases se pueden tratar por separado con facilidad, porque el código skeleton ofrece las funciones **name\_\_open()** y **name\_\_load()** por separado. Esto te permite manipular la información eBPF antes de cargarla si lo deseas. Esto suele hacerse para configurar el programa antes de cargarlo. Por ejemplo, puedo inicializar la variable global c del contador con un valor determinado, como sigue:

```c
skel = hello_buffer_config_bpf__open();
if (!skel) {
    // Error ...
}
skel->data->c = 10;
err = hello_buffer_config_bpf__load(skel);
```

El tipo de datos que devuelve la función **hello_buffer_config_bpf\_\_open()** y que se pasa a la función **hello_buffer_config_bpf\_\_load()** es una estructura llamada **hello_buffer_config_bpf**, definida en el fichero de cabecera skeleton, que contiene información sobre todos los mapas, programas y datos definidos en el fichero objeto.

> Consejo
>
> El objeto skeleton (en este ejemplo, **hello_buffer_config_bpf**) es solo una representación en el espacio de usuario de la información en bytes ELF. Una vez cargado en el núcleo, si vuelves a cambiar los valores del objeto, eso no tendrá ningún efecto sobre los datos del lado del núcleo. Así, por ejemplo, cambiar skel->data->c después de la carga no producirá ningún efecto.

#### Acceder a un mapa existente

Por defecto, _libbpf_ también crea todos los mapas definidos en el bytecode ELF, pero a veces quizá quieras escribir un programa eBPF que reutilice un mapa existente. Ya viste un ejemplo de este tipo en el capítulo anterior, donde viste cómo **bpftool** recorría todos los mapas buscando uno que coincidiera con un nombre determinado. Otro motivo frecuente para utilizar un mapa es compartir información entre dos programas eBPF distintos, de modo que solo un programa crea el mapa. La función **bpf_map\_\_set_autocreate()** te permite anular la creación automática de _libbpf_.

Entonces, ¿cómo se accede a un mapa existente? Un mapa puede fijarse y, si conoces la ruta fijada, puedes obtener el descriptor de fichero de un mapa existente con **bpf_obj_get()**. A continuación se muestra un ejemplo muy sencillo (en el repositorio GitHub, _chapter5/find-map.c_):

```c
struct bpf_map_info info = {};
unsigned int len = sizeof(info);

int findme = bpf_obj_get("/sys/fs/bpf/findme");
if (findme <= 0) {
    printf("No FD\n");
} else {
    bpf_obj_get_info_by_fd(findme, &info, &len);
    printf("Name: %s\n", info.name);
}
```

Para probarlo, puedes utilizar **bpftool** para crear un mapa, como sigue:

```bash
$ bpftool map create /sys/fs/bpf/findme type array key 4 value 32 entries 4 name findme
```

Al ejecutar el ejecutable find-map se imprimirá la siguiente salida:

```bash
Name: findme
```

Volvamos al ejemplo _hello-buffer-config_ y al código skeleton.

#### Adjuntar a un evento

La siguiente función skeleton del ejemplo adjunta el programa a la función de llamada al sistema **execve**:

```c
err = hello_buffer_config_bpf__attach(skel);
```

La biblioteca _libbpf_ obtiene automáticamente el punto de adjunción a partir de la definición **SEC()** de ese programa. Si no has definido por completo el punto de adjunción, hay todo un conjunto de funciones de _libbpf_, como **bpf_program\_\_attach_kprobe**, **bpf_program\_\_attach_xdp**, etc., para adjuntar los distintos tipos de programa.

#### Gestionar el búfer de eventos

La configuración del búfer perf utiliza funciones definidas por la propia libbpf, en lugar de funciones del skeleton:

```c
pb = perf_buffer__new(bpf_map__fd(skel->maps.output), 8, handle_event, lost_event, NULL, NULL);
```

Puedes ver que la función **perf_buffer\_\_new()** recibe como primer parámetro el descriptor de fichero del mapa «output». El parámetro **handle_event** es una función de devolución de llamada que se invoca cuando llegan datos nuevos al búfer perf; si en el búfer perf no hay espacio suficiente para que el núcleo escriba entradas de datos, se invocará **lost_event**. En mi ejemplo, estas funciones simplemente escriben mensajes en pantalla.

Por último, el programa debe sondear el búfer perf repetidamente:

```c
while (true) {
    err = perf_buffer__poll(pb, 100);
    ...
}
```

100 es el tiempo de espera, en milisegundos. Cuando llegan datos o el búfer se llena, se invocarán las funciones de devolución de llamada configuradas anteriormente.

Por último, para liberar los recursos, libero el búfer perf y destruyo el programa eBPF y los mapas del núcleo, como sigue:

```c
perf_buffer__free(pb);
hello_buffer_config_bpf__destroy(skel);
```

En libbpf hay todo un conjunto de funciones relacionadas con **perf_buffer\_\*** y **ring_buffer\_\*** para ayudarte a gestionar los búferes de eventos.

Si compilas y ejecutas este programa de ejemplo **hello-buffer-config**, verás la siguiente salida (muy parecida a la que viste en el capítulo 4):

```bash
23664 501 bash Hello World
23665 501 bash Hello World
23667 0 cron Hello World
23668 0 sh Hello World
```

### Ejemplos de código con Libbpf

Hay muchos ejemplos excelentes de programas eBPF basados en _libbpf_ que puedes utilizar como inspiración y guía para escribir tus propios programas eBPF:

- El proyecto [_libbpf-bootstrap_](https://github.com/libbpf/libbpf-bootstrap) pretende ayudarte a empezar con un conjunto de programas de ejemplo.
- El proyecto BCC ha migrado muchas de las herramientas originales basadas en BCC a versiones de _libbpf_. Puedes encontrarlas en el [directorio _libbpf-tools_](https://github.com/iovisor/bcc/tree/master/libbpf-tools).

## Resumen

CO-RE permite que los programas eBPF se ejecuten en una versión del núcleo distinta de aquella con la que se construyeron. Esto mejora enormemente la portabilidad de eBPF y facilita mucho el trabajo a quienes desarrollan herramientas listas para producción que quieren ofrecer a usuarias y usuarios y a clientas y clientes.

En este capítulo has aprendido cómo CO-RE consigue esto codificando la información de tipos en el fichero objeto compilado y utilizando la reubicación para reescribir las instrucciones cuando se cargan en el núcleo. También has aprendido a escribir código en C que utiliza _libbpf_: el programa eBPF que se ejecuta en el núcleo y un programa de espacio de usuario que gestiona el ciclo de vida de estos programas basándose en el código skeleton de BPF generado automáticamente. En el capítulo siguiente aprenderás cómo el núcleo verifica si un programa eBPF puede ejecutarse de forma segura.

## Ejercicios

Estas son algunas maneras de seguir explorando BTF, CO-RE y _libbpf_:

1. Utiliza **bpftool btf dump map** y **bpftool btf dump prog** para consultar, respectivamente, la información BTF relacionada con mapas y programas. Recuerda que puedes especificar un único mapa y un único programa de varias maneras.
2. Compara la salida de **bpftool btf dump file** y **bpftool btf dump prog** para el mismo programa en su forma de fichero objeto ELF y una vez cargado en el núcleo. Deberían ser idénticas.
3. Examina la salida de depuración de _bpftool -d prog load hello-buffer-config.bpf.o /sys/fs/bpf/hello_. Verás cada parte que se está cargando, la comprobación de la licencia, las reubicaciones que se producen y la salida que describe cada instrucción del programa BPF.
4. Prueba a compilar un programa BPF con distintos ficheros de cabecera _vmlinux_ de BTFHub y busca en la salida de depuración de **bpftool** las reubicaciones que cambian los desplazamientos.
5. Modifica el programa _hello-buffer-config.c_ para que puedas configurar mensajes distintos para diferentes ID de usuaria o usuario usando un mapa (de forma parecida al ejemplo _hello-buffer-config.py_ del capítulo 4).
6. Prueba a cambiar el nombre de la sección en **SEC();**, quizá por uno propio. Cuando cargues el programa en el núcleo deberías ver un error, porque _libbpf_ no puede reconocer el nombre de la sección. Esto muestra cómo _libbpf_ utiliza los nombres de sección para determinar qué tipo de programa BPF es. Puedes intentar escribir tu propio código de adjunción para adjuntar explícitamente al evento que elijas, en lugar de depender de la adjunción automática de _libbpf_.
