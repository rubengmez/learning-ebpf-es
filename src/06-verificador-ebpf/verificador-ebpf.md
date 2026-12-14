# Capítulo 6. El verificador de eBPF

He mencionado varias veces el paso de verificación, así que ya sabes que, cuando cargas un programa de eBPF en el núcleo, este proceso de verificación garantiza que el programa es seguro. En este capítulo, profundizaremos en cómo el verificador logra ese objetivo.

La verificación comprueba cada ruta de ejecución posible del programa y se asegura de que cada instrucción es segura. El verificador también hace algunas actualizaciones al bytecode para prepararlo para su ejecución. En este capítulo, mostraré algunos ejemplos de fallos de verificación, empezando por un ejemplo que funciona correctamente y modificándolo para que el código resulte inválido para el verificador.

> Nota
>
> El código de ejemplo de este capítulo se encuentra en el directorio chapter6 del repositorio, en [github.com/lizrice/learning-ebpf](https://github.com/lizrice/learning-ebpf).

Este capítulo no intenta abarcar todas las comprobaciones que puede realizar el verificador. Es solo una visión general, acompañada de ejemplos, para ayudarte a tratar los errores de verificación con los que puedes encontrarte al escribir tu propio código de eBPF.

Hay un detalle importante: el verificador trabaja sobre el bytecode de eBPF, no directamente sobre el código fuente. El bytecode depende del resultado del compilador. Por razones como la optimización del compilador, los cambios en el código fuente pueden no traducirse siempre en el resultado que esperas en el bytecode y, en consecuencia, puede que tampoco obtengas el resultado que esperas en el juicio del verificador. Por ejemplo, el verificador rechazará instrucciones inalcanzables, pero el compilador puede optimizarlas y eliminarlas antes de que el verificador las vea.

## El proceso de verificación

El verificador analiza el programa para evaluar todas las rutas de ejecución posibles. Comprueba las instrucciones paso a paso, en orden, en lugar de ejecutarlas realmente. En el proceso, utiliza una estructura llamada **bpf_reg_state** para hacer seguimiento del estado de cada registro (me refiero aquí a los registros de la máquina virtual de eBPF presentados en el capítulo 3). Esta estructura incluye un campo llamado bpf_reg_type, que describe el tipo del valor guardado en ese registro. Estos son los tipos posibles:

- **NOT_INIT**, que indica que el registro aún no tiene ningún valor asignado.
- **SCALAR_VALUE**, que indica que el registro se ha establecido en un valor que no representa un puntero.
- Varios tipos **PTR*TO*\***, que indican que el registro contiene un puntero a algo. Por ejemplo:
  - **PTR_TO_CTX**: ese registro guarda un puntero al contexto pasado como argumento al programa BPF.
  - **PTR_TO_PACKET**: ese registro apunta a un paquete de red (guardado en el núcleo como skb->data ).
  - **PTR_TO_MAP_KEY** o **PTR_TO_MAP_VALUE**: seguro que adivinas lo que significan.

Hay otros varios tipos **PTR*TO*\***; puedes encontrar el conjunto completo de la enumeración en el [fichero de cabecera _linux/bpf.h_](https://elixir.bootlin.com/linux/latest/source/include/linux/bpf.h).

La estructura **bpf_reg_state** también hace seguimiento del rango de valores que puede contener un registro. El verificador utiliza esta información para determinar si se ha intentado una operación no válida.

Cada vez que el verificador se encuentra con una bifurcación, debe decidir si continúa ejecutando en orden o salta a una instrucción diferente; el verificador copia el estado actual de todos los registros y lo apila, y explora una de las rutas posibles. Continúa evaluando instrucciones hasta llegar a la instrucción de retorno al final del programa (o hasta alcanzar el límite actual de número de instrucciones procesadas, actualmente un millón de instrucciones (durante mucho tiempo, este límite fue de 4.096 instrucciones, lo que limitaba enormemente la complejidad de los programas de eBPF. Este límite sigue aplicándose a los usuarios sin privilegios que ejecutan programas BPF.)), en ese momento, desapila una bifurcación de la pila para evaluarla a continuación. Si encuentra una instrucción que podría dar lugar a una operación no válida, la verificación fracasa.

El coste computacional de verificar cada posibilidad puede ser elevado, por lo que en la práctica existe una técnica de optimización llamada *poda del estado (state pruning)*, que evita reevaluar rutas de programa que son esencialmente equivalentes. Mientras el verificador avanza por el programa, registra el estado de todos los registros en determinadas instrucciones del programa. Si más tarde llega a la misma instrucción con los registros en un estado coincidente, no es necesario seguir verificando el resto de esa ruta, porque ya sabe que es válida.

Se ha dedicado [un trabajo considerable a optimizar el verificador](https://lwn.net/Articles/794934/) y el proceso de poda. El verificador solía almacenar el estado de poda antes y después de cada instrucción de salto, pero el análisis demostró que esto hacía que, de media, se almacenara un estado aproximadamente cada cuatro instrucciones y que la inmensa mayoría de esos estados de poda nunca coincidiera. En la práctica, resultó más eficaz almacenar el estado de poda cada 10 instrucciones, independientemente de las bifurcaciones.

> Nota
>
> Puedes leer más detalles sobre cómo funciona el verificador en la [documentación del núcleo](https://docs.kernel.org/bpf/verifier.html).

## El log del verificador

Cuando un programa no supera la verificación, el verificador genera un log que muestra cómo ha llegado a la conclusión de que ese programa no es válido. Si usas **bpftool prog load**, el log del verificador se enviará a stderr. Cuando escribas programas con _libbpf_, puedes usar la función **libbpf_set_print()** para establecer un manejador que mostrará (o realizará cualquier otra acción útil con) cualquier error. (Verás un ejemplo así en el código fuente _hello-verifier.c_ de este capítulo.)

> Nota
>
> Si realmente quieres profundizar en qué está haciendo el verificador, puedes hacer que genere logs tanto de éxito como de fracaso. En el fichero _hello-verifier.c_ también hay un ejemplo básico. Consiste en pasar a las llamadas de libbpf un búfer que contenga el contenido del log del verificador, una llamada que carga el programa en el núcleo, y luego escribir el contenido de ese log en pantalla.

El log del verificador contiene un resumen del trabajo realizado por el verificador, como el siguiente:

```bash
processed 61 insns (limit 1000000) max_states_per_insn 0 total_states 4 peak_states 4 mark_read 3
```

En este ejemplo, el verificador ha procesado 61 instrucciones, incluida la misma instrucción varias veces al poder llegar a ella por rutas diferentes. Ten en cuenta que el límite de complejidad de un millón es el tope del número de instrucciones del programa; en la práctica, si el código contiene bifurcaciones, el verificador procesará algunas instrucciones varias veces.

El número total de estados almacenados (total_states) es 4, que en este programa sencillo coincide con el número máximo de estados almacenados (peak_states). Si se podan algunos estados, el número máximo puede ser inferior al total.

La salida del log incluye las instrucciones BPF analizadas por el verificador, junto con las líneas correspondientes del código fuente en C (si el fichero objeto se ha compilado con la marca **-g**, incluirá información de depuración) y un resumen de la información de estado del verificador. A continuación se muestra un extracto de ejemplo del log del verificador relacionado con las primeras líneas del programa de _hello-verifier.bpf.c_:

```bash
0: (bf) r6 = r1
# El log incluye las líneas del código fuente para facilitar la comprensión de cómo se relaciona la salida con el código fuente. Estas líneas de código fuente están disponibles porque en el paso de compilación se utilizó la marca -g para generar información de depuración.
; data.counter = c;
1: (18) r1 = 0xffff800008178000
3: (61) r2 = *(u32 *)(r1 +0)
 # Este es un ejemplo de la salida de cierta información de estado de los registros en el log. Nos dice que, en esta etapa, el registro 1 contiene un valor de mapa, el registro 6 guarda el contexto y el registro 10 es el puntero de marco (o de pila), usado para guardar variables locales.
 R1_w=map_value(id=0,off=0,ks=4,vs=16,imm=0) R6_w=ctx(id=0,off=0,imm=0) R10=fp0
; c++;
4: (bf) r3 = r2
5: (07) r3 += 1
6: (63) *(u32 *)(r1 +0) = r3
 # Este es otro ejemplo de información de estado de los registros. Aquí puedes ver no solo el tipo del valor guardado en cada registro (inicializado), sino también el rango de valores posibles de los registros 2 y 3.
 R1_w=map_value(id=0,off=0,ks=4,vs=16,imm=0) R2_w=inv(id=1,umax_value=4294967295,
 var_off=(0x0; 0xffffffff)) R3_w=inv(id=0,umin_value=1,umax_value=4294967296,
 var_off=(0x0; 0x1ffffffff)) R6_w=ctx(id=0,off=0,imm=0) R10=fp0
```

Profundicemos un poco más en esto. Acabo de decir que el registro 6 guarda el contexto, y el log del verificador lo indica mediante **R6_w=ctx(id=0,off=0,imm=0)**. Esto se estableció en la primera línea del bytecode, en la que el registro 1 se copió al registro 6. Al llamar a un programa de eBPF, el registro 1 siempre guarda el parámetro de contexto pasado al programa. ¿Por qué copiarlo al registro 6? Bueno, cuando se llama a una función auxiliar de BPF, los argumentos que se pasan se transmiten a través de los registros 1 a 5. La función auxiliar no modifica el contenido de los registros 6 a 9, así que guardar el contexto en el registro 6 significa que el código puede llamar a funciones auxiliares sin perder la información del contexto.

El registro 0 se utiliza para el valor de retorno de las funciones auxiliares y también para el valor de retorno del programa de eBPF. El registro 10 siempre guarda un puntero al marco de pila de eBPF (y el programa de eBPF no puede modificarlo).

Veamos la información de estado de los registros 2 y 3 después de la instrucción 6:

```bash
R2_w=inv(id=1,umax_value=4294967295,var_off=(0x0; 0xffffffff))
R3_w=inv(id=0,umin_value=1,umax_value=4294967296,var_off=(0x0; 0x1ffffffff))
```

El registro 2 no tiene valor mínimo; el **umax_value** mostrado aquí en decimal corresponde a 0xFFFFFFFF, que es el valor máximo que puede guardar este tipo en este registro de 8 bytes (nota del traductor: no es el máximo que puede guardar el registro, sino el máximo del tipo guardado en el registro). En otras palabras, en este punto el registro puede guardar cualquier valor posible.

En la instrucción 4, el contenido del registro 2 se copió al registro 3 y luego la instrucción 5 sumó 1 a ese valor. Por tanto, el valor del registro 3 puede ser 1 o mayor. En la información de estado del registro 3 se puede ver que su **umin_value** está establecido en 1 y su **umax_value** en 0xFFFFFFFF.

El verificador no solo utiliza la información de estado de cada registro, sino también la información sobre el rango de valores que puede contener cada registro para determinar las rutas posibles del programa. Esto también se utiliza para la poda de estado que mencioné antes: si el verificador se encuentra en la misma posición del código y cada registro tiene el mismo tipo y el mismo rango de valores posibles, no es necesario seguir evaluando esa ruta. Y lo que es más importante: si el estado actual es un subconjunto de un estado visto anteriormente, también puede podarse.

## Visualización del flujo de control

El verificador explora todas las rutas posibles en un programa de eBPF y, si intentas depurar un problema, ver esas rutas puede resultar útil. La herramienta **bpftool** puede ayudar a conseguirlo generando un diagrama de flujo de control del programa en [formato DOT](https://graphviz.org/doc/info/lang.html) y luego puedes convertirlo a un formato de imagen, como este:

```bash
$ bpftool prog dump xlated name kprobe_exec visual > out.dot
$ dot -Tpng out.dot > out.png
```

Esto producirá una representación visual del flujo de control como la mostrada en la figura 6-1.

![](./figure-6-1.jpg)
_Figura 6-1. Parte del contenido del diagrama de flujo de control (el diagrama completo se encuentra en chapter6/ kprobe_exec.png en el [repositorio de GitHub](http://github.com/lizrice/learning-ebpf) del libro)_

## Verificación de funciones auxiliares

No se permite llamar directamente a ninguna función del núcleo desde un programa de eBPF (a menos que esté registrada como kfunc, algo que encontrarás en el capítulo siguiente), pero eBPF proporciona muchas funciones auxiliares que permiten a los programas acceder a información del núcleo. Hay una [página de ayuda en línea de bpf-helpers](https://man7.org/linux/man-pages/man7/bpf-helpers.7.html) que intenta documentar todas estas funciones.

Las distintas funciones auxiliares son adecuadas para distintos tipos de programas BPF. Por ejemplo, la función auxiliar **bpf_get_current_pid_tgid()** recupera el ID del proceso y el ID del hilo actuales del espacio de usuario, pero llamarla desde un programa XDP carece de sentido, porque los programas XDP son activados por paquetes recibidos en una interfaz de red y no interviene ningún proceso de usuario. Puedes ver este ejemplo cambiando la definición **SEC()** del programa eBPF _hello_ en _hello-verifier.bpf.c_ de **kprobe** a **xdp**. Al intentar cargar ese programa, la salida del verificador ofrece el siguiente mensaje:

```bash
...
16: (85) call bpf_get_current_pid_tgid#14
unknown func bpf_get_current_pid_tgid#14
```

**unknow func** no significa que la función sea completamente desconocida, solo que es desconocida para ese tipo de programa BPF. (El tipo de programa BPF es el tema del capítulo siguiente; por ahora puedes considerarlos como programas adecuados para adjuntarlos a distintos tipos de eventos.)

## Argumentos de las funciones auxiliares

Por ejemplo, si consultas [_kernel/bpf/helpers.c_](https://elixir.bootlin.com/linux/latest/source/kernel/bpf/helpers.c) (también se definen funciones auxiliares en otros lugares del código fuente, como [*kernel/trace/ bpf_trace.c*](kernel/trace/ bpf_trace.c) y [_net/core/filter.c_](https://elixir.bootlin.com/linux/v5.19.17/source/net/core/filter.c)), verás que cada función auxiliar tiene una estructura **bpf_func_proto**, como en este ejemplo de la función auxiliar **bpf_map_lookup_elem()**:

```c
const struct bpf_func_proto bpf_map_lookup_elem_proto = {
    .func = bpf_map_lookup_elem,
    .gpl_only = false,
    .pkt_access = true,
    .ret_type = RET_PTR_TO_MAP_VALUE_OR_NULL,
    .arg1_type = ARG_CONST_MAP_PTR,
    .arg2_type = ARG_PTR_TO_MAP_KEY,
};
```

Esta estructura define las restricciones sobre los argumentos y el valor de retorno de la función auxiliar. Como el verificador hace seguimiento del tipo del valor guardado en cada registro, si intentas pasar a una función auxiliar un argumento de tipo incorrecto, el verificador lo detectará. Por ejemplo, prueba a cambiar los argumentos de la llamada a **bpf_map_lookup_elem()** en el programa _hello_ como se muestra a continuación:

```c
p = bpf_map_lookup_elem(&data, &uid);
```

Ahora ya no se pasa **&my_config** (un puntero al mapa), sino **&data** (un puntero a una estructura de variable local). Desde el punto de vista del compilador esto es válido, por lo que puedes compilar el fichero objeto BPF _hello-verifier.bpf.o_, pero cuando intentes cargar el programa en el núcleo verás un error similar a este en el log del verificador:

```bash
27: (85) call bpf_map_lookup_elem#1
R1 type=fp expected=map_ptr
```

Aquí, **fp** representa el *puntero de marco*, que es la zona de memoria de la pila donde se almacenan las variables locales. El registro 1 cargó la dirección de la variable local llamada data, pero la función necesita un puntero a un mapa (como indica el campo **arg1_type** en la estructura **bpf_func_proto** mostrada antes). Al hacer seguimiento del tipo del valor almacenado en cada registro, el verificador puede detectar esta diferencia.

## Comprobación de la licencia

Si una función auxiliar de BPF que usas tiene licencia GPL, el verificador también comprueba que tu programa tenga una licencia compatible con la GPL. La última línea del código de ejemplo del capítulo 6, _hello-verifier.bpf.c_, define la sección «licencia», que contiene la cadena **Dual BSD/GPL**. Si se elimina esta línea, la salida de la verificación del programa será la siguiente:

```bash
...
37: (85) call bpf_probe_read_kernel#113
cannot call GPL-restricted function from non-GPL compatible program
```

Esto se debe a que el campo **gpl_only** de la función auxiliar **bpf_probe_read_kernel()** está establecido en **true**. Ese programa de eBPF había llamado antes a otras funciones auxiliares, pero ninguna tenía licencia GPL, por lo que el verificador no se opuso a su uso.

El proyecto BCC mantiene [una lista de funciones auxiliares](https://github.com/iovisor/bcc/blob/master/docs/kernel-versions.md#helpers) que indica si tienen licencia GPL. Si te interesan más detalles sobre cómo se implementan las funciones auxiliares, consulta la sección correspondiente de la Guía de referencia de BPF y XDP.

## Comprobación del acceso a la memoria

El verificador realiza numerosas comprobaciones para garantizar que los programas BPF solo accedan a la memoria a la que deberían acceder.

Por ejemplo, al procesar paquetes de red, solo se permite a los programas XDP acceder a las posiciones de memoria que componen ese paquete de red. El comienzo de la mayoría de los programas XDP se parece mucho a lo siguiente:

```c
SEC("xdp")
int xdp_load_balancer(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
...
```

La estructura **xdp_md** pasada como información de contexto al programa describe el paquete de red recibido. El campo **ctx->data** de esa estructura es la posición inicial del paquete en memoria, mientras que **ctx->data_end** es la posición final del paquete en memoria. El verificador se asegurará de que el programa no rebase esos límites.

Por ejemplo, el siguiente programa de _hello_verifier.bpf.c_ es válido:

```c
SEC("xdp")
int xdp_hello(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    bpf_printk("%x", data_end);
    return XDP_PASS;
}
```

Las variables **data** y **data_end** son muy similares, pero el verificador es lo bastante inteligente para reconocer que **data_end** está relacionado con la posición final del paquete. Tu programa debe comprobar que cualquier valor leído del paquete no rebase esa posición, y no te permitirá «hacer trampas» modificando el valor de **data_end**. Prueba a añadir la línea siguiente antes de la llamada a **bpf_printk()**:

```c
data_end++;
```

El verificador se quejará así:

```bash
; data_end++;
1: (07) r3 += 1
R3 pointer arithmetic on pkt_end prohibited
```

En otro ejemplo, al acceder a un array, debes asegurarte de que no sea posible acceder a un índice fuera del rango de ese array. En el código de ejemplo, hay una parte que lee un carácter de un array de mensajes, como se muestra a continuación:

```c
if (c < sizeof(message)) {
    char a = message[c];
    bpf_printk("%c", a);
}
```

Esto está bien, porque hay una comprobación explícita que garantiza que la variable contador **c** no supera el tamaño del array de mensajes. Pero si se produce un simple error off-by-one, el programa no superará la verificación:

```c
if (c <= sizeof(message)) {
    char a = message[c];
    bpf_printk("%c", a);
}
```

El verificador fallará y mostrará un mensaje de error parecido al siguiente:

```bash
invalid access to map value, value_size=16 off=16 size=1
R2 max value is outside of the allowed memory range
```

De este mensaje se deduce claramente que hay un acceso no válido a un valor del mapa, porque el valor que puede guardar el registro 2 es demasiado grande para indexar el mapa. Si estás depurando este error, necesitarás revisar el log en detalle para averiguar en qué línea del código fuente se produjo el problema. Antes de emitir el mensaje de error, el log termina de la siguiente manera (he eliminado parte de la información de estado para mayor claridad):

```bash
; if (c <= sizeof(message)) {
# Si seguimos examinando el valor del registro 1, el log muestra que su máximo es 12 (0x0c en hexadecimal). Sin embargo, message está definido como un array de caracteres de 12 bytes, así que solo los índices 0 a 11 están dentro de su rango. De ahí puedes ver que el error procede de la prueba del código fuente c <= sizeof(message).
30: (25) if r1 > 0xc goto pc+10
 R0_w=map_value_or_null(id=2,off=0,ks=4,vs=12,imm=0) R1_w=inv(id=0,
 umax_value=12,var_off=(0x0; 0xf)) R6=ctx(id=0,off=0,imm=0) ...
; char a = message[c];
# En la instrucción 31, el registro 2 se establece en una dirección de memoria y luego se incrementa el valor del registro 1. La salida muestra que esto corresponde a la línea de código que accede a message[c], así que, como es natural, el registro 2 se establece para que apunte al array de mensajes y luego se incrementa el valor de c, que se guarda en el registro 1.
31: (18) r2 = 0xffff800008e00004
33: (0f) r2 += r1
last_idx 33 first_idx 19
regs=2 stack=0 before 31: (18) r2 = 0xffff800008e00004
regs=2 stack=0 before 30: (25) if r1 > 0xc goto pc+10
regs=2 stack=0 before 29: (61) r1 = *(u32 *)(r8 +0)
# Al remontar desde el error, la última información de estado de los registros muestra que el máximo del registro 2 puede ser 12.
34: (71) r3 = *(u8 *)(r2 +0)
 R0_w=map_value_or_null(id=2,off=0,ks=4,vs=12,imm=0) R1_w=invP(id=0,
 umax_value=12,var_off=(0x0; 0xf)) R2_w=map_value(id=0,off=4,ks=4,vs=16,
 umax_value=12,var_off=(0x0; 0xf),s32_max_value=15,u32_max_value=15)
 R6=ctx(id=0,off=0,imm=0) ...
```

En el paso 2, inferí algunas relaciones entre los registros y las variables del código fuente que representan, a partir de las líneas del código fuente que el verificador proporciona en el log. Puedes comprobar si esto es correcto consultando el log del verificador, y si el código se compiló sin información de depuración, en realidad puede que tengas que hacerlo. Dado que existe información de depuración, tiene sentido utilizarla.

El array **message** está declarado como variable global y, como quizá recuerdes del capítulo 3, las variables globales se implementan mediante un mapa. Esto explica por qué el mensaje de error menciona «acceso no válido a un valor del mapa».

## Comprobación de los punteros antes de desreferenciarlos

Una forma sencilla de hacer que un programa en C se bloquee es desreferenciar un puntero cuando tiene valor cero (también llamado _null_). Un puntero indica dónde se guarda un valor en la memoria; el cero no es una posición de memoria válida. El verificador de eBPF exige comprobar todos los punteros antes de desreferenciarlos, para que no se produzca ese bloqueo.

El código de ejemplo de _hello-verifier.bpf.c_ utiliza la línea siguiente para buscar un mensaje personalizado que pueda existir para algún usuario en el mapa hash **my_config**:

```c
p = bpf_map_lookup_elem(&my_config, &uid);
```

Si no hay ninguna entrada correspondiente a **uid** en ese mapa, p (el puntero a la estructura de mensaje **msg_t**) se establecerá a cero. A continuación se muestra otro código que intenta desreferenciar ese posible puntero nulo:

```c
char a = p->message[0];
bpf_printk("%c", a);
```

Compila sin problemas, pero el verificador lo rechaza, como se muestra a continuación:

```bash
; p = bpf_map_lookup_elem(&my_config, &uid);
25: (18) r1 = 0xffff263ec2fe5000
27: (85) call bpf_map_lookup_elem#1
# El valor de retorno de la llamada a la función auxiliar se guarda en el registro 0. Aquí, ese valor se guarda en el registro 7. Esto significa que el registro 7 ahora guarda el valor de la variable local p.
28: (bf) r7 = r0
; char a = p->message[0];
# Esta instrucción intenta desreferenciar el valor del puntero p. El verificador ha estado haciendo seguimiento del estado del registro 7 y sabe que puede guardar un puntero a un valor del mapa, o puede ser nulo.
29: (71) r3 = *(u8 *)(r7 +0)
R7 invalid mem access 'map_value_or_null'
```

El verificador rechaza el intento de desreferenciar un puntero nulo, pero si hay una comprobación explícita, el programa lo superará, como se muestra a continuación:

```c
if (p != 0) {
    char a = p->message[0];
    bpf_printk("%d", cc);
}
```

Algunas funciones auxiliares incluyen la comprobación de punteros. Por ejemplo, si consultas la página de ayuda en línea de bpf-helpers, verás que la firma de la función **bpf_probe_read_kernel()** es la siguiente:

```c
long bpf_probe_read_kernel(void *dst, u32 size, const void *unsafe_ptr)
```

El tercer argumento de esta función es **unsafe_ptr**. Este es un ejemplo de una función auxiliar de BPF que ayuda a escribir código seguro al encargarse por ti de la comprobación. Puedes pasar un posible puntero nulo, pero solo como tercer argumento llamado **unsafe_ptr**; la función auxiliar comprobará si es nulo antes de intentar desreferenciarlo.

## Acceso al contexto

A cada programa de eBPF se le pasa cierta información de contexto como argumento, pero según el programa y el tipo de adjunción, puede que solo se le permita acceder a parte de esa información de contexto. Por ejemplo, los [programas de punto de seguimiento (tracepoint)](https://lwn.net/Articles/683504/) reciben un puntero a los datos de determinados puntos de seguimiento. El formato de esos datos depende del punto de seguimiento concreto, pero todos empiezan con unos campos comunes, aunque los programas de eBPF no pueden acceder a esos campos comunes. Solo se puede acceder a los campos posteriores específicos del punto de seguimiento. Intentar leer o escribir el campo incorrecto provocará un error **invalid bpf_context access**. En los ejercicios al final de este capítulo hay un ejemplo de esto.

## Ejecución hasta el final

El verificador garantiza que los programas de eBPF puedan terminar su ejecución; de lo contrario, existe el riesgo de consumir recursos indefinidamente. Para ello, establece un límite sobre el número total de instrucciones procesadas, como mencioné antes; en el momento de redactar este texto, dicho límite es de un millón de instrucciones. Este límite está codificado en el núcleo; no es una opción configurable. Si el verificador aún no ha llegado al final del programa BPF antes de procesar tantas instrucciones, rechazará el programa.

Una forma sencilla de crear un programa que nunca termine es escribir un bucle que nunca acabe. Veamos cómo crear bucles en un programa de eBPF.

## Bucles

Para garantizar la terminación, hasta la versión 5.3 del núcleo (que trajo muchas optimizaciones y mejoras importantes para el verificador de BPF, resumidas muy bien en el artículo de LWN [Bounded loops in BPF for the 5.3 kernel](https://lwn.net/Articles/794934/)), existía una restricción sobre los bucles. Ejecutar las mismas instrucciones en un bucle requiere saltar hacia atrás a instrucciones anteriores, algo que antes el verificador no permitía. Los programadores de eBPF resolvían este problema utilizando la directiva del compilador **#pragma unroll**, que le dice al compilador que genere para cada iteración del bucle un conjunto de instrucciones de bytecode iguales (o muy parecidas). Esto ahorra al programador tener que escribir código repetido, pero en el bytecode generado se verán instrucciones repetidas.

A partir de la versión 5.3, durante el proceso del verificador de comprobación de todas las rutas de ejecución posibles, este no solo sigue las bifurcaciones hacia delante, sino también hacia atrás. Esto significa que puede aceptar algunos bucles, siempre que las rutas de ejecución se mantengan dentro del límite de un millón de instrucciones.

Puedes ver un ejemplo de bucle en el programa de ejemplo _xdp_hello_. La versión del bucle que supera la verificación es la siguiente:

```c
for (int i=0; i < 10; i++) {
    bpf_printk("Looping %d", i);
}
```

El log del verificador (cuando tiene éxito) mostrará que ya ha recorrido la ruta de ejecución de ese bucle 10 veces. Hacer esto no alcanza el límite de complejidad de un millón de instrucciones. En los ejercicios de este capítulo, otra versión de ese bucle alcanzará ese límite y la verificación fracasará.

En la versión 5.17 se introdujo una nueva función auxiliar, **bpf_loop()**, que facilita que el verificador acepte bucles y también permite ejecutarlos de forma más eficiente. Esta función auxiliar toma el número máximo de iteraciones como primer argumento y también recibe una función a la que se llama en cada iteración. Independientemente de cuántas veces se llame a esa función, el verificador solo tiene que verificar una vez las instrucciones BPF de esa función. Esa función puede devolver un valor distinto de cero para indicar que no es necesario volver a llamarla, lo que se utiliza para terminar el bucle antes de tiempo una vez alcanzado el resultado deseado.

También hay una función auxiliar, [**bpf_for_each_map_elem()**](https://github.com/torvalds/linux/commit/69c087ba6225b574afb6e505b72cb75242a3d844), que proporciona una función callback para cada elemento del mapa.

## Comprobación del valor de retorno

El valor de retorno de un programa de eBPF se guarda en el registro 0 (R0). Si el programa deja R0 sin inicializar, el verificador fracasará, como se muestra a continuación:

```bash
R0 !read_ok
```

Puedes probar esto comentando todo el código de la función; por ejemplo, cambia el ejemplo **xdp_hello** así:

```c
SEC("xdp")
int xdp_hello(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    // bpf_printk("%x", data_end);
    // return XDP_PASS;
}
```

Esto hará que el verificador fracase. Pero si descomentas la línea de código de la función auxiliar **bpf_printf()**, ¡el verificador no se quejará aunque el código fuente no establezca un valor de retorno explícito!

Esto se debe a que el registro 0 también se utiliza para guardar el valor de retorno de las funciones auxiliares. Tras volver de una función auxiliar en un programa de eBPF, el registro 0 ya no está sin inicializar.

## Instrucciones no válidas

Como habrás aprendido en la discusión del capítulo 3 sobre la máquina (virtual) de eBPF, un programa de eBPF está formado por un conjunto de instrucciones de bytecode. El verificador comprueba si las instrucciones del programa son instrucciones de bytecode válidas —por ejemplo, que solo utilicen códigos de operación conocidos—.

Si el compilador generara bytecode no válido, se consideraría un error del compilador, así que, a menos que elijas (por alguna razón que solo tú conoces) escribir bytecode de eBPF manualmente, es poco probable que se produzca este tipo de error del verificador. Sin embargo, recientemente se han añadido algunas instrucciones nuevas, como las operaciones atómicas. Si el bytecode que compilas utiliza esas instrucciones, no superará la verificación en versiones antiguas del núcleo.

## Instrucciones inalcanzables

El verificador también rechaza los programas que contienen instrucciones inalcanzables. Normalmente, esas instrucciones las optimiza y elimina el compilador.

## Resumen

Cuando me interesé inicialmente por eBPF, hacer que el código superara el verificador me parecía un arte misterioso: se rechazaba código que parecía válido, con errores que parecían aleatorios. Con el tiempo, el verificador ha recibido muchas mejoras y, en este capítulo, has visto varios ejemplos en los que el log del verificador ofrece pistas que te ayudan a encontrar dónde está el problema.

Cuando tienes un modelo mental de cómo funciona la máquina (virtual) de eBPF, esas pistas resultan más útiles. eBPF utiliza un conjunto de registros para el almacenamiento temporal de valores al ejecutar programas de eBPF. El verificador hace seguimiento del tipo de cada registro y del rango de valores posibles para garantizar que los programas de eBPF sean seguros en tiempo de ejecución.

Si intentas escribir tu propio código de eBPF, puede que necesites ayuda para resolver errores del verificador. El [canal de Slack de la comunidad de eBPF](http://ebpf.io/slack) es un buen lugar donde pedir ayuda, y muchas personas también han encontrado sugerencias en StackOverflow.

## Ejercicios

Estas son más formas de provocar errores del verificador. Comprueba si puedes relacionar la salida del log del verificador con el error encontrado:

1. En la sección «Comprobación del acceso a la memoria», viste que el verificador rechaza el acceso que rebasa el final del array de la variable global **message**. En el código de ejemplo, hay una parte que accede de forma parecida a la variable local **data.message**:

   ```c
   if (c < sizeof(data.message)) {
       char a = data.message[c];
       bpf_printk("%c", a);
   }
   ```

   Prueba a ajustar el código cometiendo el mismo error off-by-one (out-by-one) sustituyendo < por <=; verás un mensaje de error sobre **invalid variable-offset read**
   **from stack R2**.

2. En el código de ejemplo, encuentra el bucle comentado en xdp_hello. Prueba a añadir el primer bucle (es decir, descomentándolo), como se muestra a continuación:

   ```c
   for (int i=0; i < 10; i++) {
       bpf_printk("Looping %d", i);
   }
   ```

   Deberías ver en el log del verificador una serie de líneas repetidas, como las siguientes:

   ```c
   42: (18) r1 = 0xffff800008e10009
   44: (b7) r2 = 11
   45: (b7) r3 = 8
   46: (85) call bpf_trace_printk#6
    R0=inv(id=0) R1_w=map_value(id=0,off=9,ks=4,vs=26,imm=0) R2_w=inv11
    R3_w=inv8 R6=pkt_end(id=0,off=0,imm=0) R7=pkt(id=0,off=0,r=0,imm=0)
    R10=fp0
   last_idx 46 first_idx 42
   regs=4 stack=0 before 45: (b7) r3 = 8
   regs=4 stack=0 before 44: (b7) r2 = 11
   ```

   A partir del log, identifica el registro que hace seguimiento de la variable del bucle i.

3. Ahora prueba a añadir un bucle que fracasará, como se muestra a continuación:

   ```c
   for (int i=0; i < c; i++) {
       bpf_printk("Looping %d", i);
   }
   ```

   Deberías ver que el verificador intenta explorar este bucle para llegar a una conclusión, pero alcanza el límite de complejidad de instrucciones antes de terminar (porque la variable global c no tiene límite).

4. Escribe un programa que se adjunte a un punto de seguimiento. (Puede que ya lo hayas hecho en los ejercicios del capítulo 4.) Echa un vistazo por adelantado a la sección «Puntos de seguimiento» del capítulo siguiente y podrás ver la definición de la estructura del parámetro de contexto, que empieza con estos campos:

   ```c
   unsigned short common_type;
   unsigned char common_flags;
   unsigned char common_preempt_count;
   int common_pid;
   ```

   Crea tu propia versión de esa estructura, que empiece así, y haz que el parámetro de contexto del programa sea un puntero a esa estructura. En el programa, prueba a acceder a cualquiera de esos campos y verás que el verificador fracasa por **invalid bpf_context access**.
