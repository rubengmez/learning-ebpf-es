# Capítulo 3. Anatomía de un programa de eBPF

En el capítulo anterior ya viste un programa sencillo de «Hello World» de eBPF escrito con el framework BCC. En este capítulo hay un ejemplo de programa «Hello World» escrito por completo en C para que puedas ver algunos de los detalles que BCC se encarga de gestionar en segundo plano.

Este capítulo también muestra las distintas fases por las que pasa un programa de eBPF desde el código fuente hasta la ejecución, como se muestra en la figura 3-1.

![Alt text](figure-3-1.png)

_Figura 3-1. El código fuente en C (o Rust) se compila a bytecode de eBPF, que o bien se puede compilar en tiempo de ejecución (JIT-compiled), o bien interpretarse como instrucciones de código máquina nativas_

Un programa de eBPF es un conjunto de instrucciones de bytecode de eBPF. Puedes escribir código eBPF directamente en forma de bytecode de eBPF, igual que se puede programar en lenguaje ensamblador. Normalmente, es más fácil trabajar con lenguajes de programación de alto nivel. Al menos en el momento de escribir este texto, puedo decir que la inmensa mayoría del código eBPF está escrito en C[^1] y luego se compila a bytecode de eBPF.

En principio, este bytecode se ejecuta en la máquina virtual de eBPF del núcleo.

## La máquina virtual de eBPF

La máquina virtual de eBPF, como otras máquinas virtuales, está implementada por software. Recibe programas representados en forma de instrucciones de bytecode de eBPF y convierte esas instrucciones en instrucciones de código máquina nativas que se ejecutan en la CPU.

En las primeras implementaciones de eBPF, las instrucciones de bytecode se interpretaban y ejecutaban en el núcleo: es decir, cada vez que se ejecutaba un programa eBPF, el núcleo comprobaba las instrucciones, las convertía en código máquina y las ejecutaba. Por motivos de rendimiento, y para evitar algunas vulnerabilidades relacionadas con Spectre en el intérprete de eBPF, la ejecución interpretada ha sido sustituida en gran medida por la compilación en tiempo real (just-in-time, JIT). *Compilar* significa que cuando un programa se carga en el núcleo, la conversión de bytecode a instrucciones de código máquina nativas solo se produce una vez.

El bytecode de eBPF está formado por un conjunto de instrucciones que operan sobre los registros (virtuales) de eBPF. El diseño del conjunto de instrucciones y del modelo de registros de eBPF busca coincidir con las arquitecturas de CPU habituales para que el paso de compilar o interpretar el bytecode a código máquina sea relativamente sencillo.

### Registros de eBPF

La máquina virtual de eBPF usa 10 registros de propósito general, numerados del 0 al 9. Además, el registro 10 se usa como puntero al marco de pila (solo se puede leer, no se puede escribir en él). Al ejecutar un programa BPF, los valores almacenados en estos registros se usan para llevar la cuenta del estado.

Hay que entender que estos registros de la máquina virtual de eBPF están implementados por software. Puedes verlos en el código fuente del núcleo de Linux, en el [_fichero de cabecera include/uapi/linux/bpf.h_](https://elixir.bootlin.com/linux/v5.19.17/source/include/uapi/linux/bpf.h), desde `BPF_REG_0` hasta `BPF_REG_10`.

Antes de que empiece la ejecución de un programa eBPF, el parámetro de contexto se carga en el registro 1. El valor de retorno de la función se almacena en el registro 0.

Cuando el código eBPF va a llamar a una función, los argumentos de esa función se colocan en los registros 1 a 5 (si hay menos de cinco argumentos, no se usan todos los registros).

### Instrucciones de eBPF

El mismo [_fichero de cabecera linux/bpf.h_](https://elixir.bootlin.com/linux/v5.19.17/source/include/uapi/linux/bpf.h) define una estructura llamada `bpf_insn`, que representa una instrucción BPF:

```c
struct bpf_insn {
	__u8	code;		/* opcode */  // 1
	__u8	dst_reg:4;	/* dest register */  // 2
	__u8	src_reg:4;	/* source register */
	__s16	off;		/* signed offset */  // 3
	__s32	imm;		/* signed immediate constant */
};
```

1. Cada instrucción tiene un código de operación, que define la operación que debe ejecutar esa instrucción: por ejemplo, sumar un valor a un registro (del valor almacenado), o saltar a otra instrucción del programa[^2]. En la [«especificación no oficial de eBPF (Unofficial eBPF spec)»](https://github.com/iovisor/bpf-docs/blob/master/eBPF.md) del proyecto iovisor se enumera la lista de instrucciones válidas.
2. Las distintas operaciones pueden implicar hasta dos registros.
3. Según la operación, puede haber también un valor de desplazamiento y/o un valor entero «inmediato».

La estructura `bpf_insn` tiene una longitud de 64 bits (o 8 bytes). Sin embargo, a veces una instrucción puede necesitar más de 8 bytes de espacio. Si hay que poner un registro a un valor de 64 bits, no es posible meter los 64 bits de ese valor junto con el código de operación y la información de los registros en una sola estructura. En estos casos, la instrucción usa la *codificación de instrucción ancha*, con una longitud total de 16 bytes. Verás ejemplos de esto en este capítulo.

Cuando se carga en el núcleo, el bytecode de un programa eBPF está representado por una serie de estructuras `bpf_insn`. El verificador somete esta información a diversas comprobaciones para garantizar que el código se ejecuta de forma segura. En el capítulo 6 aprenderás más sobre el proceso de verificación.

La mayoría de los distintos códigos de operación se pueden clasificar en las siguientes categorías:

- Cargar un valor en un registro (puede ser un inmediato, o un valor leído de la memoria o de otro registro)
- Almacenar el valor de un registro en la memoria
- Realizar operaciones aritméticas, por ejemplo, sumar un valor a un registro
- Saltar a otra instrucción si se cumple una condición determinada

> [!NOTE]
>
> Para una visión general de la arquitectura de eBPF, te recomiendo la [guía de referencia de BPF y XDP](https://docs.cilium.io/en/stable/bpf/) de la documentación del proyecto Cilium. Si necesitas más detalles, la [documentación del núcleo](https://docs.kernel.org/bpf/standardization/instruction-set.html) describe con claridad las instrucciones y la codificación de eBPF.

Vamos a usar otro ejemplo sencillo de programa eBPF y seguir su recorrido desde el código fuente en C hasta el bytecode de eBPF y después hasta las instrucciones de código máquina.

> [!NOTE]
>
> Si quieres compilar y ejecutar tú mismo este código, puedes encontrar el código y las instrucciones para preparar el entorno en [_github.com/lizrice/learning-ebpf_](https://github.com/lizrice/learning-ebpf). El código de este capítulo está en el directorio _chapter3_.
>
> Los ejemplos de este capítulo están escritos en C usando una biblioteca llamada _libbpf_. En el capítulo 5 aprenderás más sobre esta biblioteca.

## «Hello World» de eBPF para una interfaz de red

El ejemplo del capítulo anterior disparaba la salida de seguimiento de «Hello World» mediante un kprobe en una llamada al sistema; esta vez voy a mostrar un programa eBPF que se dispara cuando llega un paquete de red y muestra una línea de información de seguimiento.

El procesamiento de paquetes es una aplicación muy habitual de eBPF. En el capítulo 8 trataré este tema en detalle. Pero por ahora puede ser útil hacerse una idea básica de que cada vez que llega un paquete a una interfaz de red se dispara el programa eBPF. Ese programa puede comprobar e incluso modificar el contenido del paquete y tomar una decisión (o *veredicto (verdict)*) sobre cómo debe procesar el núcleo ese paquete. El veredicto puede indicar al núcleo que lo procese de la forma habitual, que lo descarte o que lo redirija a otro sitio.

En el ejemplo sencillo que se muestra aquí, el programa no hace ningún procesamiento con el paquete de red; solo escribe _Hello World_ y un contador en el conducto de seguimiento cada vez que se recibe un paquete de red.

El programa de ejemplo está en _chapter3/hello.bpf.c_. Para distinguir el programa eBPF del código en C del espacio de usuario que pueda existir en el mismo directorio de código fuente, poner el programa eBPF en un nombre de fichero que termine en _bpf.c_ es una convención bastante habitual. Aquí tienes el programa completo:

```c
#include <linux/bpf.h>  // 1
#include <bpf/bpf_helpers.h>

int counter = 0;  // 2

SEC("xdp")  // 3
int hello(struct xdp_md *ctx) {  // 4
    bpf_printk("Hello World %d", counter);
    counter++;
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";  // 5
```

1. Este ejemplo incluye primero algunos ficheros de cabecera. Si no estás familiarizado con la programación en C, cada programa debe incluir los ficheros de cabecera que definen cualquier estructura o función que el programa vaya a usar. Como se puede deducir del nombre de estos ficheros de cabecera, están relacionados con BPF.
2. El ejemplo muestra cómo un programa eBPF puede usar una variable global. Cada vez que se ejecuta el programa, este contador se incrementa.
3. La macro `SEC()` define una sección llamada `xdp`, que verás en el fichero objeto compilado. Más adelante, en el capítulo 5, explicaré con detalle el uso de los nombres de sección, pero por ahora puedes verlo simplemente como la definición de un programa eBPF de tipo eXpress Data Path (XDP).
4. Aquí se puede ver el programa eBPF propiamente dicho. En eBPF, el nombre del programa es el nombre de la función, así que este programa se llama `hello`. Usa una función auxiliar `bpf_printk` para mostrar un texto, incrementa la variable global `counter` y después devuelve el valor `XDP_PASS`. Este es el veredicto que indica al núcleo que procese este paquete de red de la forma habitual.
5. Por último, hay otra macro `SEC()` que define la cadena de licencia, un requisito clave de los programas eBPF. Algunas funciones auxiliares de BPF en el núcleo están definidas como «solo GPL (GPL only)». Si quieres usar estas funciones, tu código BPF debe declararse con una licencia compatible con GPL. Si la licencia declarada no es compatible con las funciones que usa el programa, el verificador (del que hablaremos en el capítulo 6) rechazará cargarlo. Algunos tipos de programas eBPF, incluidos los que usan BPF LSM (que se presentarán en el capítulo 9), también [deben cumplir los requisitos de compatibilidad con GPL](https://docs.kernel.org/bpf/bpf_licensing.html#using-bpf-programs-in-the-linux-kernel).

> [!NOTE]
>
> Puede que te preguntes por qué el capítulo anterior usaba `bpf_trace_printk()`, mientras que esta versión usa `bpf_printk()`. En resumen, la versión de BCC se llama `bpf_trace_printk()` y la de _libbpf_ se llama `bpf_printk()`, pero ambas son envoltorios de la función del núcleo `bpf_trace_printk()`. Andrii Nakryiko escribió [una excelente publicación](https://nakryiko.com/posts/bpf-tips-printk/) en su blog al respecto.

Este es un ejemplo de programa eBPF en un gancho XDP adjuntado a una interfaz de red. Puedes considerar el evento XDP como algo que se dispara inmediatamente cuando llega un paquete de red a una interfaz de red (física o virtual).

> [!NOTE]
>
> Algunas tarjetas de red admiten descargar (offload) un programa XDP para que se ejecute en la propia tarjeta de red. Esto significa que cada paquete de red que llega se puede procesar en la tarjeta de red sin tocar la CPU de la máquina. Un programa XDP puede comprobar e incluso modificar cada paquete de red, por lo que esto es muy útil para realizar operaciones de alto rendimiento como la protección contra DDoS, los cortafuegos o el equilibrio de carga. En el capítulo 8 aprenderás más sobre esta capacidad.

Ya has visto el código fuente en C; el siguiente paso es compilarlo en un fichero objeto que el núcleo pueda entender.

## Compilar el fichero objeto de eBPF

Nuestro código fuente eBPF necesita compilarse en instrucciones de código máquina que la máquina virtual de eBPF pueda entender: bytecode de eBPF. El compilador Clang del [proyecto LLVM](https://llvm.org/) puede hacer esta tarea especificando `-target bpf`. Aquí tienes un extracto de un Makefile usado para compilar:

```makefile
hello.bpf.o: %.o: %.c
	clang \
	    -target bpf \
		-I/usr/include/$(shell uname -m)-linux-gnu \
		-g \
	    -O2 -c $< -o $@
```

Esto generará un fichero objeto llamado _hello.bpf.o_ a partir del código fuente _hello.bpf.c_. Aquí la opción `-g` es opcional[^3], puede generar información de depuración, de modo que al inspeccionar el fichero objeto puedas ver a la vez el código fuente y el bytecode. Vamos a inspeccionar este fichero objeto para entender mejor el código eBPF que contiene.

## Inspeccionar el fichero objeto de eBPF

Normalmente se usa la herramienta `file` para determinar el contenido de un fichero:

```bash
$ file hello.bpf.o
hello.bpf.o: ELF 64-bit LSB relocatable, eBPF, version 1 (SYSV), with debug_info, not stripped
```

Esto indica que es un fichero ELF (Executable and Linkable Format, formato ejecutable y enlazable), que contiene código eBPF, adecuado para una plataforma de 64 bits con arquitectura LSB (bit menos significativo). Si se usó la opción `-g` en el paso de compilación, contendrá información de depuración.

Puedes usar `llvm-objdump` para inspeccionar más este fichero objeto y ver las instrucciones eBPF que contiene:

```bash
$ llvm-objdump -S hello.bpf.o
```

Aunque no estés familiarizado con el desensamblado, la salida de este comando no es difícil de entender:

```bash
hello.bpf.o:    file format elf64-bpf  # 1

Disassembly of section xdp:  # 2

0000000000000000 <hello>:  # 3
;     bpf_printk("Hello World %d", counter);  # 4
       0:       18 06 00 00 00 00 00 00 00 00 00 00 00 00 00 00 r6 = 0 ll
       2:       61 63 00 00 00 00 00 00 r3 = *(u32 *)(r6 + 0)
       3:       18 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 r1 = 0 ll
       5:       b7 02 00 00 0f 00 00 00 r2 = 15
       6:       85 00 00 00 06 00 00 00 call 6
;     counter++;  # 5
       7:       61 61 00 00 00 00 00 00 r1 = *(u32 *)(r6 + 0)
       8:       07 01 00 00 01 00 00 00 r1 += 1
       9:       63 16 00 00 00 00 00 00 *(u32 *)(r6 + 0) = r1
;     return XDP_PASS;  # 6
      10:       b7 00 00 00 02 00 00 00 r0 = 2
      11:       95 00 00 00 00 00 00 00 exit
```

1. La primera línea confirma además que _hello.bpf.o_ es un fichero ELF de 64 bits que contiene código eBPF (algunas herramientas usan el término _BPF_ y otras el término _eBPF_, sin ningún motivo especial; como ya se ha dicho antes, en la actualidad ambos términos son prácticamente intercambiables).
2. A continuación viene el desensamblado de la sección `xdp`, que coincide con la definición `SEC()` en el código fuente en C.
3. Esa sección es una función llamada `hello`.
4. Cinco instrucciones de bytecode de eBPF correspondientes a la línea `bpf_printk("Hello World %d", counter");` del código fuente.
5. Tres líneas de instrucciones de bytecode de eBPF utilizadas para incrementar la variable `counter`.
6. Otras dos líneas de bytecode generadas por el código fuente `return XDP_PASS;`.

A menos que te interese especialmente, no es necesario que entiendas con precisión cómo se relaciona cada línea de bytecode con el código fuente. ¡El compilador genera el bytecode para que no tengas que preocuparte por estos detalles! Pero vamos a ver la salida con un poco más de detalle para que puedas comprender la relación entre esta salida y las instrucciones y registros de eBPF que has aprendido antes en este capítulo.

En el lado izquierdo de cada línea de bytecode puedes ver el desplazamiento de esa instrucción en la memoria respecto a la posición de `hello`. Como se ha mencionado antes en este capítulo, la longitud de una instrucción eBPF suele ser de 8 bytes y, en una plataforma de 64 bits, cada posición de memoria puede alojar 8 bytes, por lo que el desplazamiento suele aumentar en 1 con cada instrucción. Sin embargo, la primera instrucción de este programa necesita, precisamente, la codificación de instrucción ancha de 16 bytes, para poder poner el registro 6 a un valor de 64 bits `0`. Por eso, el desplazamiento de la segunda línea de instrucción de la salida es 2. Después hay otra instrucción de 16 bytes que pone el registro 1 a un valor de 64 bits `0`. Más adelante, las instrucciones restantes ocupan 8 bytes cada una, por lo que el desplazamiento aumenta en uno en cada línea.

El primer byte de cada línea es el código de operación e indica la operación que ejecutará el núcleo, y a la derecha de la línea de instrucción está la interpretación de la instrucción en un formato legible para una persona. En el momento de escribir este texto, el proyecto iovisor tiene la [documentación](https://github.com/iovisor/bpf-docs/blob/master/eBPF.md) más completa sobre los códigos de operación de eBPF, pero la [documentación oficial del núcleo de Linux](https://docs.kernel.org/bpf/standardization/instruction-set.html) se está completando poco a poco, y la fundación eBPF está elaborando una [documentación estándar](https://github.com/ietf-wg-bpf/ebpf-docs) que no depende de un sistema operativo concreto.

Por ejemplo, veamos la instrucción con desplazamiento 5, que se muestra a continuación:

```bash
5:       b7 02 00 00 0f 00 00 00 r2 = 15
```

El código de operación de esta instrucción es `0xb7` y, según la documentación, su pseudocódigo correspondiente es `dst = imm`, que se puede entender como «poner el registro destino al valor inmediato». El destino lo define el segundo byte `0x02`, que significa «registro 2». El número «inmediato» (o literal) aquí es `0x0f`, es decir, `15` en decimal. Por tanto, podemos entender que esta instrucción le dice al núcleo «pon el registro 2 al valor 15». Esto se corresponde con la salida que se ve a la derecha de la instrucción: `r2 = 15`.

La instrucción con desplazamiento 10 es similar:

```bash
10:       b7 00 00 00 02 00 00 00 r0 = 2
```

Esta línea de instrucción usa también el código de operación `0xb7`, esta vez para poner el valor del registro 0 a `2`. Cuando un programa eBPF termina de ejecutarse, el registro 0 contiene el valor de retorno, y el valor de `XDP_PASS` es `2`. Esto coincide con la lógica del código fuente, que consiste en devolver siempre `XDP_PASS`.

Ya sabes que _hello.bpf.o_ contiene un programa eBPF que existe en forma de bytecode. El siguiente paso es cargarlo en el núcleo.

## Cargar el programa en el núcleo

En este ejemplo, vamos a usar una herramienta llamada `bpftool`. También puedes cargar el programa por vía programática; más adelante en el libro verás ejemplos relacionados.

> [!NOTE]
>
> Algunas distribuciones de Linux proporcionan paquetes que incluyen `bpftool`, o puedes [compilarlo desde el código fuente](https://github.com/libbpf/bpftool). Puedes encontrar más detalles sobre la instalación o compilación de esta herramienta en [el blog de Quentin Monnet](https://qmonnet.github.io/whirl-offload/2021/09/23/bpftool-features-thread/) y también más documentación y uso en [el sitio web de Cilium](https://docs.cilium.io/en/latest/bpf/#bpftool).

Aquí tienes un ejemplo de cómo usar `bpftool` para cargar el programa en el núcleo. Ten en cuenta que quizá necesites obtener los permisos BPF necesarios para `bpftool` como root (o usando `sudo`).

```bash
$ bpftool prog load hello.bpf.o /sys/fs/bpf/hello
```

Esto cargará el programa eBPF desde el fichero objeto que hemos compilado y lo «fijará» en la ubicación `/sys/fs/bpf/hello`[^4]. Para este comando, que no haya salida indica que ha tenido éxito; también puedes usar `ls` para confirmar que el programa está en su sitio:

```bash
$ ls /sys/fs/bpf
hello
```

El programa eBPF se ha cargado correctamente. Vamos a usar la herramienta `bpftool` para obtener más información sobre este programa y su estado en el núcleo.

## Inspeccionar el programa cargado

La herramienta `bpftool` puede enumerar todos los programas cargados en el núcleo. Si lo intentas tú mismo, quizá veas en la salida algunos programas eBPF preexistentes, pero por claridad solo muestro las líneas relacionadas con nuestro ejemplo de «Hello World»:

```bash
$ bpftool prog list
...
540: xdp name hello tag d35b94b4c0c10efb gpl
    loaded_at 2022-08-02T17:39:47+0000 uid 0
    xlated 96B jited 148B memlock 4096B map_ids 165,166
    btf_id 254
```

Al programa se le ha asignado el ID 540. Este identificador es el número asignado a cada programa cargado. Conociendo el ID, puedes usar `bpftool` para mostrar más información sobre este programa. Esta vez, mostramos la salida en formato JSON embellecido para que se vean los nombres y valores de los campos:

```bash
$ bpftool prog show id 540 --pretty
{
    "id": 540,
    "type": "xdp",
    "name": "hello",
    "tag": "d35b94b4c0c10efb",
    "gpl_compatible": true,
    "loaded_at": 1659461987,
    "uid": 0,
    "bytes_xlated": 96,
    "jited": true,
    "bytes_jited": 148,
    "bytes_memlock": 4096,
    "map_ids": [165,166
    ],
    "btf_id": 254
}
```

Según los nombres de los campos, muchos contenidos son fáciles de entender:

- El ID del programa es 540.
- El campo `type` nos dice que este programa puede adjuntarse a una interfaz de red usando eventos XDP. Otros tipos de programas BPF pueden adjuntarse a otros tipos de eventos; hablaremos de ello en detalle en el capítulo 7.
- El nombre del programa es `hello`, que es el nombre de la función en el código fuente.
- `tag` es otro identificador de este programa; más adelante lo describiré con detalle.
- Este programa usa una licencia compatible con GPL.
- Hay una marca de tiempo que muestra cuándo se cargó el programa.
- El ID de usuario 0 (es decir, root) cargó este programa.
- Hay 96 bytes de bytecode de eBPF traducido en este programa; te lo mostraré más adelante.
- Este programa ya se ha compilado con JIT; la compilación ha producido 148 bytes de código máquina, que también te presentaré más adelante.
- El campo `bytes_memlock` nos dice que este programa ha reservado 4096 bytes de memoria que no se paginarán.
- Este programa hace referencia a mapas BPF con ID 165 y 166. Como en el código fuente no hay ninguna referencia aparente a mapas, esto puede resultar sorprendente. Más adelante en este capítulo verás cómo usar la semántica de mapas para gestionar datos globales en un programa eBPF.
- En el capítulo 5 aprenderás sobre BTF; por ahora solo necesitas saber que `btf_id` indica que este programa tiene un bloque de información BTF. Esta información solo se incluye en el fichero objeto si se compiló usando la opción `-g`.

### Etiqueta (tag) del programa BPF

La etiqueta (tag) es el valor hash SHA (Secure Hashing Algorithm, algoritmo hash seguro) de todas las instrucciones del programa y puede usarse como otro identificador del programa. Cada vez que se carga o descarga un programa, el ID puede cambiar, pero la etiqueta se mantiene invariable. La herramienta `bpftool` acepta referenciar programas BPF mediante ID, nombre, etiqueta o ruta fijada, por lo que en este ejemplo todos los siguientes comandos darán la misma salida:

- `bpftool prog show id 540`
- `bpftool prog show name hello`
- `bpftool prog show tag d35b94b4c0c10efb`
- `bpftool prog show pinned /sys/fs/bpf/hello`

Puedes tener varios programas con el mismo nombre, e incluso varias instancias de programas con la misma etiqueta, pero el ID y la ruta fijada son siempre únicos.

### Bytecode traducido

El campo `bytes_xlated` nos dice cuántos bytes de código eBPF «traducido» hay. Este es el resultado del bytecode de eBPF después de pasar por el verificador (y de que el núcleo lo haya podido modificar, por motivos que trataré más adelante en el libro).

Vamos a usar `bpftool` para mostrar la versión traducida de nuestro código de «Hello World»:

```bash
$ bpftool prog dump xlated name hello
int hello(struct xdp_md * ctx):
; bpf_printk("Hello World %d", counter);
    0: (18) r6 = map[id:165][0]+0
    2: (61) r3 = *(u32 *)(r6 +0)
    3: (18) r1 = map[id:166][0]+0
    5: (b7) r2 = 15
    6: (85) call bpf_trace_printk#-78032
; counter++;
    7: (61) r1 = *(u32 *)(r6 +0)
    8: (07) r1 += 1
    9: (63) *(u32 *)(r6 +0) = r1
; return XDP_PASS;
    10: (b7) r0 = 2
    11: (95) exit
```

Esto es muy parecido al código desensamblado que has visto antes en la salida de `llvm-objdump`. Las direcciones de desplazamiento son las mismas y las instrucciones son similares: por ejemplo, podemos ver que la instrucción con desplazamiento 5 es `r2=15`.

### Código máquina compilado con JIT

Aunque el bytecode traducido es de muy bajo nivel, todavía no es código máquina. eBPF usa un compilador JIT para convertir el bytecode de eBPF en código máquina que se ejecute de forma nativa en la CPU destino. El campo `bytes_jited` muestra que, tras esta conversión, el programa tiene una longitud de 108 bytes.

> [!NOTE]
>
> Para obtener un mayor rendimiento, los programas eBPF suelen compilarse con JIT. Otra alternativa es interpretar el bytecode de eBPF en tiempo de ejecución. El diseño del conjunto de instrucciones y los registros de eBPF es bastante parecido al código máquina nativo, lo que hace que la interpretación sea directa y relativamente rápida, pero los programas compilados son más rápidos, y en la actualidad la mayoría de las arquitecturas admiten JIT[^5].

La herramienta `bpftool` puede generar un volcado en lenguaje ensamblador de este código JIT. ¡Aunque no estés familiarizado con el lenguaje ensamblador, no te preocupes si esto te parece completamente ininteligible! Lo he incluido para mostrar todas las conversiones por las que pasa el código eBPF desde el código fuente hasta las instrucciones de código máquina ejecutables. Aquí tienes el comando y su salida:

```bash
$ bpftool prog dump jited name hello
int hello(struct xdp_md * ctx):
bpf_prog_d35b94b4c0c10efb_hello:
; bpf_printk("Hello World %d", counter);
    0: hint #34
    4: stp x29, x30, [sp, #-16]!
    8: mov x29, sp
    c: stp x19, x20, [sp, #-16]!
    10: stp x21, x22, [sp, #-16]!
    14: stp x25, x26, [sp, #-16]!
    18: mov x25, sp
    1c: mov x26, #0
    20: hint #36
    24: sub sp, sp, #0
    28: mov x19, #-140733193388033
    2c: movk x19, #2190, lsl #16
    30: movk x19, #49152
    34: mov x10, #0
    38: ldr w2, [x19, x10]
    3c: mov x0, #-205419695833089
    40: movk x0, #709, lsl #16
    44: movk x0, #5904
    48: mov x1, #15
    4c: mov x10, #-6992
    50: movk x10, #29844, lsl #16
    54: movk x10, #56832, lsl #32
    58: blr x10
    5c: add x7, x0, #0
; counter++;
    60: mov x10, #0
    64: ldr w0, [x19, x10]
    68: add x0, x0, #1
    6c: mov x10, #0
    70: str w0, [x19, x10]
; return XDP_PASS;
    74: mov x7, #2
    78: mov sp, sp
    7c: ldp x25, x26, [sp], #16
    80: ldp x21, x22, [sp], #16
    84: ldp x19, x20, [sp], #16
    88: ldp x29, x30, [sp], #16
    8c: add x0, x7, #0
    90: ret
```

> [!NOTE]
>
> Algunas distribuciones empaquetadas de `bpftool` todavía no admiten volcar la salida JIT. Si ocurre esto, verás «Error: No libbfd support.». Puedes compilar tú mismo bpftool siguiendo las instrucciones en _[https://github.com/libbpf/bpftool](https://github.com/libbpf/bpftool)_.

Ya has visto que el programa de «Hello World» se ha cargado en el núcleo, pero en este momento todavía no está asociado a ningún evento, por lo que nada hará que se ejecute. Necesita adjuntarse a un evento.

## Adjuntar a un evento

El tipo del programa debe coincidir con el tipo del evento al que se adjunta; en el capítulo 7 aprenderás más sobre esto. Este ejemplo es un programa XDP y puedes usar `bpftool` para adjuntar el programa eBPF de ejemplo al evento XDP de una interfaz de red, como se muestra a continuación:

```bash
$ bpftool net attach xdp id 540 dev eth0
```

> [!NOTE]
>
> En el momento de escribir este texto, la herramienta `bpftool` todavía no admite adjuntar todos los tipos de programa, pero [se ha ampliado recientemente](https://lore.kernel.org/bpf/1665736275-28143-2-git-send-email-wangyufen@huawei.com/) para adjuntar automáticamente k(ret)probes, u(ret)probes y tracepoints.

Aquí he usado el ID del programa, 540, pero también puedes usar el nombre (siempre que sea único) o la etiqueta para identificar el programa que quieres adjuntar. En este ejemplo, ya he adjuntado el programa a la interfaz de red `eth0`.

Puedes usar `bpftool` para ver todos los programas eBPF adjuntados a la red:

```bash
$ bpftool net list
xdp:
eth0(2) driver id 540

tc:

flow_dissector:
```

El programa con ID 540 se ha adjuntado al evento XDP de la interfaz `eth0`. Esta salida también ofrece algunas pistas sobre otros eventos potenciales en los que se pueden adjuntar programas eBPF en la pila de protocolos de red: `tc` y `flow_dissector`. Consulta el capítulo 7 para ver más contenido.

También puedes usar `ip link` para comprobar la interfaz de red; la salida se muestra a continuación (algunos detalles se han eliminado por claridad):

```bash
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT
group default qlen 1000
    ...
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 xdp qdisc fq_codel state UP
mode DEFAULT group default qlen 1000
    ...
    prog/xdp id 540 tag 9d0e949f89f1a82c jited
    ...
```

En este ejemplo hay dos interfaces: la interfaz de bucle local `lo`, usada para enviar tráfico a procesos locales, y la interfaz `eth0`, que conecta la máquina local con el exterior. Esta salida también muestra que eth0 tiene un programa eBPF compilado con JIT, con ID `540` y etiqueta `9d0e949f89f1a82c`, adjuntado a su gancho XDP.

> [!NOTE]
>
> También puedes usar `ip link` para adjuntar un programa XDP a una interfaz de red o para separarlo de la interfaz. Lo dejo como ejercicio al final de este capítulo y facilito más ejemplos en el capítulo 7.

En este momento, cada vez que se recibe un paquete de red, el programa eBPF _hello_ produce salida de seguimiento. Puedes comprobarlo ejecutando `cat /sys/kernel/debug/tracing/trace_pipe`. Esto debería mostrar una gran cantidad de salida similar a la siguiente:

```bash
<idle>-0    [003] d.s.. 655370.944105: bpf_trace_printk: Hello World 4531
<idle>-0    [003] d.s.. 655370.944587: bpf_trace_printk: Hello World 4532
<idle>-0    [003] d.s.. 655370.944896: bpf_trace_printk: Hello World 4533
```

Si no recuerdas dónde está el conducto de seguimiento, puedes obtener la misma salida usando el comando `bpftool prog tracelog`.

En comparación con la salida del capítulo 2, esta vez ningún comando ni ID de proceso está asociado a cada evento; en su lugar, ves que el principio de cada línea de seguimiento es `<idle>-0`. En el capítulo 2, cada evento de llamada al sistema se producía porque un proceso que ejecutaba un comando en el espacio de usuario llamaba a la API de llamada al sistema. Ese ID de proceso y comando forman parte del contexto en el que se ejecuta el programa eBPF. Pero en este ejemplo, el evento XDP se produce porque llega un paquete de red. En este momento no hay ningún proceso en el espacio de usuario asociado a ese paquete: cuando se dispara el programa eBPF _hello_, el sistema, además de recibir el paquete en memoria, todavía no ha hecho nada con él, y no sabe qué es ese paquete ni adónde va.

Como era de esperar, puedes ver que el valor del contador en la salida de seguimiento aumenta en 1 cada vez. En el código fuente, `counter` es una variable global. Veamos cómo se consigue esto en eBPF usando mapas.

## Variables globales

Como aprendiste en el capítulo anterior, un mapa de eBPF es una estructura de datos a la que se puede acceder desde un programa eBPF o desde el espacio de usuario. Como el mismo mapa puede ser accedido varias veces por distintas ejecuciones del mismo programa, se puede usar para guardar estado entre ejecuciones distintas. Varios programas también pueden acceder al mismo mapa. Debido a estas características, la semántica de mapas se puede usar como variables globales.

> [!NOTE]
>
> Antes de que [en 2019 se añadiera la compatibilidad con variables globales](https://lore.kernel.org/bpf/20190228231829.11993-7-daniel@iogearbox.net/t/#u), los programadores de eBPF tenían que escribir mapas de forma explícita para realizar la misma tarea.

Antes viste que `bpftool` muestra que este programa de ejemplo usa dos mapas con ID 165 y 166. (Si lo intentas tú mismo, puede que veas ID distintos, porque estos ID se asignan cuando se crean los mapas en el núcleo). Vamos a explorar qué contienen estos mapas.

La herramienta `bpftool` puede mostrar los mapas cargados en el núcleo. Por claridad, solo mostraré las entradas 165 y 166 relacionadas con el programa de ejemplo «Hello World»:

```bash
$ bpftool map list
165: array name hello.bss   flags 0x400
    key 4B value 4B max_entries 1 memlock 4096B
    btf_id 254
166: array name hello.rodata flags 0x80
    key 4B value 15B max_entries 1 memlock 4096B
    btf_id 254 frozen
```

En el fichero objeto compilado desde el programa en C, la sección bss[^6] suele guardar variables globales; puedes usar `bpftool` para comprobar su contenido, como se muestra a continuación:

```bash
$ bpftool map dump name hello.bss
[{
        "value": {
            ".bss": [{
                    "counter": 11127
                }
            ]
        }
    }
]
```

También puedo usar `bpftool map dump id 165` para recuperar la misma información. Si vuelvo a ejecutar cualquiera de estos comandos, veré que el contador ha aumentado, porque el programa se ejecuta cada vez que se recibe un paquete de red.

Como aprenderás en el capítulo 5, `bpftool` solo puede imprimir con formato bonito los nombres de los campos del mapa (aquí, el nombre de la variable `counter`) cuando la información BTF está disponible, y esa información solo se incluye si se compiló usando la opción `-g`. Si se omite la opción en el paso de compilación, verás lo siguiente:

```bash
$ bpftool map dump name hello.bss
key: 00 00 00 00 value: 19 01 00 00
Found 1 element
```

Sin información BTF, `bpftool` no puede saber qué nombres de variable se usaron en el código fuente. Como en este mapa solo hay un elemento, puedes deducir que el valor hexadecimal `19 01 00 00` debe de ser el valor actual de `counter` (decimal `281`, porque el orden de los bytes es el menos significativo primero).

Aquí ves que el programa eBPF usa la semántica de mapas para leer y escribir variables globales. Al inspeccionar otro mapa, como verás, el mapa también se usa para guardar datos estáticos.

Otro mapa llamado `hello.rodata` sugiere que puede ser datos de solo lectura relacionados con nuestro programa _hello_. Puedes volcar el contenido de este mapa para ver que contiene la cadena que el programa eBPF usa para el seguimiento:

```bash
$ bpftool map dump name hello.rodata
[{
        "value": {
            ".rodata": [{
                "hello.____fmt": "Hello World %d"
                }
            ]
        }
    }
]
```

Si no compilaste el fichero objeto usando la opción `-g`, verás la siguiente salida:

```bash
$ bpftool map dump id 166
key: 00 00 00 00    value: 48 65 6c 6c 6f 20 57 6f  72 6c 64 20 25 64 00
Found 1 element
```

En este mapa hay un par clave-valor, y el valor contiene 12 bytes de datos terminados en 0. Puede que no te sorprenda que estos bytes sean la representación ASCII de la cadena `"Hello World %d"`.

Ahora ya hemos terminado de inspeccionar este programa y sus mapas; es hora de limpiarlo. Primero lo separamos del evento que lo dispara.

## Separar el programa

Puedes usar el siguiente comando para separar (detach) el programa de la interfaz de red:

```bash
$ bpftool net detach xdp dev eth0
```

Si este comando se ejecuta correctamente, no habrá salida, pero puedes confirmar que el programa ya no está adjuntado por la ausencia de la entrada XDP en la salida de `bpftool net list`:

```bash
$ bpftool net list
xdp:

tc:

flow_dissector:
```

Sin embargo, el programa sigue cargado en el núcleo:

```bash
$ bpftool prog show name hello
395: xdp name hello tag 9d0e949f89f1a82c gpl
    loaded_at 2022-12-19T18:20:32+0000 uid 0
    xlated 48B jited 108B memlock 4096B map_ids 4
```

## Descargar el programa

Actualmente todavía no hay un comando inverso de `bpftool prog load` (al menos en el momento de escribir este texto), pero puedes eliminar el programa del núcleo borrando el pseudo-fichero fijado:

```bash
$ rm /sys/fs/bpf/hello
$ bpftool prog show name hello
```

Como el programa ya no está cargado en el núcleo, este comando `bpftool` no produce salida.

## Llamadas de BPF a BPF (BPF to BPF Calls)

En el capítulo anterior viste la aplicación de las llamadas finales (tail calls) y mencioné que ahora también es posible llamar a funciones desde un programa eBPF. Veamos un ejemplo sencillo; igual que el ejemplo de llamada final, lo adjuntaremos al punto de trazado `sys_enter`, pero esta vez trazará el código de operación de la llamada al sistema. Puedes encontrar el código en _chapter3/hello-func.bpf.c_.

Con fines de demostración, escribí una función muy sencilla para extraer el código de operación de la llamada al sistema de los argumentos del punto de trazado:

```c
static __attribute((noinline)) int get_opcode(struct bpf_raw_tracepoint_args *ctx) {
    return ctx->args[1];
}
```

Cuando fuera posible, el compilador podría incorporar en línea (inline) esta función tan sencilla, porque solo la llamaré desde un sitio. Como esto debilitaría el sentido de este ejemplo, añadí `__attribute((noinline))` para forzar al compilador a no incorporarla. En circunstancias normales, probablemente deberías prescindir de esto y permitir que el compilador optimice según sea necesario.

La función eBPF que llama a esa función es la siguiente:

```c
SEC("raw_tp")
int hello(struct bpf_raw_tracepoint_args *ctx) {
    int opcode = get_opcode(ctx);
    bpf_printk("Syscall: %d", opcode);
    return 0;
}
```

Después de compilarlo como fichero objeto de eBPF, puedes usar bpftool para cargarlo en el núcleo y confirmar que se ha cargado:

```bash
$ bpftool prog load hello-func.bpf.o /sys/fs/bpf/hello
$ bpftool prog list name hello
893: raw_tracepoint name hello tag 3d9eb0c23d4ab186 gpl
    loaded_at 2023-01-05T18:57:31+0000 uid 0
    xlated 80B  jited 208B   memlock 4096B   map_ids 204
    btf_id 302
```

La parte interesante de este ejercicio es inspeccionar el bytecode de eBPF para ver la función `get_opcode()`:

```bash
$ bpftool prog dump xlated name hello
int hello(struct bpf_raw_tracepoint_args * ctx):
; int opcode = get_opcode(ctx);  # 1
    0: (85) call pc+7#bpf_prog_cbacc90865b1b9a5_get_opcode
; bpf_printk("Syscall: %d", opcode);
    1: (18) r1 = map[id:193][0]+0
    3: (b7) r2 = 12
    4: (bf) r3 = r0
    5: (85) call bpf_trace_printk#-73584
; return 0;
    6: (b7) r0 = 0
    7: (95) exit
int get_opcode(struct bpf_raw_tracepoint_args * ctx):  # 2
; return ctx->args[1];
    8: (79) r0 = *(u64 *)(r1 +8)
; return ctx->args[1];
    9: (95) exit
```

1. Aquí puedes ver que el programa eBPF `hello()` llama a `get_opcode()`. La instrucción eBPF con desplazamiento `0` es `0x85`, que según la documentación del conjunto de instrucciones corresponde a «llamada a función». A continuación, no se seguirá ejecutando la siguiente instrucción (es decir, la instrucción con desplazamiento `1`), sino que se saltarán siete instrucciones (`pc+7`), lo que significa que se ejecutará la instrucción con desplazamiento `8`.
2. Este es el bytecode de `get_opcode()`, y como esperarías, la primera instrucción tiene desplazamiento `8`.

La instrucción de llamada a función necesita poner el estado actual en la pila de la máquina virtual de eBPF para que, cuando salga la función llamada, se pueda continuar la ejecución en la función llamante. Como el tamaño de la pila está limitado a 512 bytes, las llamadas de BPF a BPF no pueden anidarse demasiado.

> [!NOTE]
>
> Para ver más detalles sobre las llamadas finales y las llamadas de BPF a BPF, consulta un excelente artículo de Jakub Sitnicki en el blog de Cloudflare: [«Assembly within! BPF tail calls on x86 and ARM»](https://blog.cloudflare.com/assembly-within-bpf-tail-calls-on-x86-and-arm).

## Resumen

En este capítulo has visto cómo convertir algo de código fuente de ejemplo en C en bytecode de eBPF y después compilarlo en código máquina para ejecutarlo en el núcleo. También has aprendido a usar `bpftool` para inspeccionar los programas y mapas cargados en el núcleo, y a adjuntar a un evento XDP.

Además, has visto ejemplos de distintos tipos de programas eBPF disparados por distintos eventos. El evento XDP se dispara cuando llega un paquete a una interfaz de red, mientras que los eventos kprobe y tracepoint se disparan al alcanzar determinados puntos en el código del núcleo. En el capítulo 7 trataré otros tipos de programas eBPF.

También has aprendido a usar mapas para implementar las variables globales de un programa eBPF, y has visto las llamadas a funciones de BPF a BPF.

El próximo capítulo presentará con más detalle qué ocurre a nivel de llamada al sistema cuando `bpftool` u otro código del espacio de usuario carga un programa y lo adjunta a un evento.

## Ejercicios

Aquí tienes algunas cosas para probar y explorar más los programas BPF:

1. Intenta usar el comando `ip link` que se muestra a continuación para adjuntar y separar un programa XDP:

   ```bash
   $ ip link set dev eth0 xdp obj hello.bpf.o sec xdp
   $ ip link set dev eth0 xdp off
   ```

2. Ejecuta cualquiera de los ejemplos BCC del capítulo 2. Mientras el programa se esté ejecutando, usa `bpftool` en una segunda ventana de terminal para inspeccionar el programa cargado. Aquí está lo que vi cuando ejecuté el ejemplo _hello-map.py_:

   ```bash
   $ bpftool prog show name hello
   197: kprobe name hello tag ba73a317e9480a37 gpl
       loaded_at 2022-08-22T08:46:22+0000 uid 0
       xlated 296B jited 328B memlock 4096B map_ids 65
       btf_id 179
       pids hello-map.py(2785)
   ```

   También puedes usar el comando `bpftool prog dump` para ver el bytecode y el código máquina de estos programas.

3. Ejecuta _hello-tail.py_ en el directorio _chapter2_; cuando se esté ejecutando, mira los programas que carga. Cuando se esté ejecutando, inspecciona los programas que carga. Verás que cada programa de llamada final aparece enumerado por separado, como se muestra a continuación:

   ```bash
   $ bpftool prog list
   ...
   120: raw_tracepoint name hello tag b6bfd0e76e7f9aac gpl
       loaded_at 2023-01-05T14:35:32+0000 uid 0
       xlated 160B jited 272B memlock 4096B map_ids 29
       btf_id 124
       pids hello-tail.py(3590)
   121: raw_tracepoint name ignore_opcode tag a04f5eef06a7f555 gpl
       loaded_at 2023-01-05T14:35:32+0000 uid 0
       xlated 16B jited 72B memlock 4096B
       btf_id 124
       pids hello-tail.py(3590)
   122: raw_tracepoint name hello_exec tag 931f578bd09da154 gpl
       loaded_at 2023-01-05T14:35:32+0000 uid 0
       xlated 112B jited 168B memlock 4096B
       btf_id 124
       pids hello-tail.py(3590)
   123: raw_tracepoint name hello_timer tag 6c3378ebb7d3a617 gpl
       loaded_at 2023-01-05T14:35:32+0000 uid 0
       xlated 336B jited 356B memlock 4096B
       btf_id 124
       pids hello-tail.py(3590)
   ```

   También puedes usar `bpftool prog dump xlated` para ver las instrucciones de bytecode y compararlas con el contenido de la sección «Llamadas de BPF a BPF».

4. _Ten cuidado con este ejercicio; es mejor que simplemente pienses por qué ocurre esto en lugar de intentarlo en la práctica._ Si devuelves el valor `0` desde un programa XDP, eso corresponde a `XDP_ABORTED` y le dice al núcleo que aborte cualquier procesamiento posterior de este paquete. Teniendo en cuenta que en C `0` normalmente significa éxito, esto puede parecer contrario a la intuición, pero así son las cosas. Por tanto, si intentas modificar el programa para que devuelva `0` y lo adjuntas a la interfaz `eth0` de la máquina virtual, todos los paquetes de red serán descartados. Si te conectas a esa máquina usando SSH, esto será muy desafortunado, ¡y puede que necesites reiniciar la máquina para recuperar el acceso!

Puedes ejecutar el programa en un contenedor para adjuntar el programa XDP a una interfaz ethernet virtual que solo afecte a ese contenedor, en lugar de a toda la máquina virtual. En _[https://github.com/lizrice/lb-from-scratch](https://github.com/lizrice/lb-from-scratch)_ hay un ejemplo.

[^1]: Cada vez más programas eBPF también empiezan a escribirse con Rust, porque el compilador de Rust admite usar el bytecode de eBPF como destino.
[^2]: Hay algunas instrucciones cuya operación se ve «modificada» por los valores de otros campos de la instrucción. Por ejemplo, en el núcleo 5.12 se introdujo un conjunto de [instrucciones atómicas](https://github.com/iovisor/bpf-docs/blob/1df94e131d6dfc4add68890c481b178ef1ae7c57/eBPF.md#atomic-instructions), que incluyen operaciones aritméticas (`ADD`, `AND`, `OR`, `XOR`) en las que el tipo de operación se especifica en el campo `imm`.
[^3]: La opción `-g` se usa para generar información BTF, necesaria para los programas eBPF CO-RE; hablaré de ello en el capítulo 5.
[^4]: Normalmente, un programa eBPF puede cargarse en el núcleo sin necesidad de fijarlo a una ubicación de fichero, pero para `bpftool` esto no es opcional: debe fijar el programa cargado. La razón se explica más adelante en la sección «Referencias a programas y mapas BPF».
[^5]: Habilitar la compilación JIT requiere habilitar la opción de configuración `CONFIG_BPF_JIT` en el núcleo, y en tiempo de ejecución la compilación JIT se puede habilitar o deshabilitar mediante el ajuste sysctl `net.core.bpf_jit_enable`. Para ver más información sobre la compatibilidad con JIT en distintas arquitecturas de chips, consulta la [documentación](https://docs.cilium.io/en/stable/bpf/#jit).
[^6]: Aquí, _bss_ significa «block started by symbol».
