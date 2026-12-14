# Capítulo 8. eBPF para redes

Como se comentó en el capítulo 1, la naturaleza dinámica de eBPF nos permite personalizar el comportamiento del núcleo. En el mundo de las redes, hay muchos comportamientos deseados que dependen de la aplicación. Por ejemplo, un operador de telecomunicaciones puede necesitar interconectar con protocolos específicos de telecomunicaciones (como SRv6); un entorno Kubernetes puede necesitar integrarse con aplicaciones tradicionales; un equilibrador de carga por hardware dedicado puede ser sustituido por un programa XDP que se ejecute en hardware genérico. eBPF permite a los programadores construir funciones de red para satisfacer necesidades específicas, sin tener que imponerlas a todos los usuarios del núcleo upstream.

Las herramientas de red basadas en eBPF ahora se utilizan ampliamente y han demostrado ser muy eficaces a gran escala. Por ejemplo, el [proyecto Cilium](https://cilium.io/) de la CNCF utiliza eBPF como plataforma para redes en Kubernetes, equilibrado de carga independiente, etc., y es ampliamente adoptado por usuarios cloud-native en diversos sectores. (A fecha de redacción, alrededor de 100 organizaciones han anunciado públicamente en su [fichero USERS.md](https://github.com/cilium/cilium/blob/main/USERS.md) que utilizan Cilium, aunque esta cifra está creciendo rápidamente. Cilium también ha sido adoptado por AWS, Google y Microsoft.) Además, Meta (antes Facebook) también ha adoptado la tecnología eBPF a gran escala; desde 2017, todos los paquetes que entran y salen de Facebook han pasado por el procesamiento de un programa XDP. Otro ejemplo público y de enorme escala es el uso de eBPF por parte de Cloudflare para la protección contra DDoS (denegación de servicio distribuida).

Todas estas son soluciones complejas y listas para producción, cuyos detalles quedan muy por fuera del alcance de este libro, pero leyendo los ejemplos de este capítulo puedes aprender a construir este tipo de soluciones de red eBPF.

> Nota
>
> El código de ejemplo de este capítulo se encuentra en el directorio _chapter8_ del repositorio [github.com/lizrice/learning-ebpf](https://github.com/lizrice/learning-ebpf).

## Descarte de paquetes

Hay varias funciones de seguridad de red que implican descartar paquetes entrantes específicos y permitir otros. Estas funciones incluyen cortafuegos, protección DDoS y mitigación de vulnerabilidades de paquetes letales (packet-of-death):

- Un cortafuegos implica decidir, paquete a paquete, si se permite un paquete en función de las direcciones IP de origen y destino y/o los números de puerto.
- La protección DDoS añade cierta complejidad, posiblemente rastreando la velocidad de llegada de paquetes de fuentes concretas, y/o detectando ciertas características del contenido de los paquetes, para determinar si un atacante o un grupo de atacantes está intentando inundar una interfaz con tráfico.
- Las vulnerabilidades de paquetes letales son una clase de vulnerabilidades del núcleo en las que el núcleo no maneja de forma segura un paquete construido de una manera específica al procesarlo. Un atacante que envíe un paquete con este formato concreto a un servidor puede explotar la vulnerabilidad, lo que podría provocar la caída del núcleo. Tradicionalmente, cuando se descubría este tipo de vulnerabilidad del núcleo, había que instalar un nuevo núcleo con la corrección, lo que a su vez requería un mantenimiento con tiempo de inactividad. Pero un programa eBPF capaz de detectar y descartar estos paquetes maliciosos puede instalarse dinámicamente y proteger el host de inmediato sin afectar a ninguna aplicación que se ejecute en la máquina.

El algoritmo de decisión de este tipo de funciones queda fuera del alcance de este libro, pero veamos cómo un programa eBPF adjunto al gancho XDP de una interfaz de red puede descartar ciertos paquetes, que es la base para implementar estos casos de uso.

### Valores de retorno de los programas XDP

La llegada de un paquete de red desencadena el programa XDP. El programa examina el paquete y, al terminar el examen, el valor de retorno da una *decisión* que indica cómo debe procesarse a continuación ese paquete:

- **XDP_PASS** indica que el paquete debe enviarse a la pila de red de la forma normal (como ocurriría si no hubiera un programa XDP).
- **XDP_DROP** descarta el paquete de inmediato.
- **XDP_TX** envía el paquete de vuelta por la misma interfaz por la que llegó.
- **XDP_REDIRECT** se utiliza para enviarlo a una interfaz de red diferente.
- **XDP_ABORTED** tiene como resultado el descarte del paquete, pero su uso significa que se produjo un error o una situación inesperada, en lugar de una decisión "normal" de descartar el paquete.

Para algunos casos de uso (como los cortafuegos), un programa XDP solo tiene que decidir si deja pasar el paquete o lo descarta. Un programa XDP que decide si descartar un paquete es, a grandes rasgos, el siguiente:

```c
SEC("xdp")
int hello(struct xdp_md *ctx) {
    bool drop;
    drop = <examine packet and decide whether to drop it>;
    if (drop)
        return XDP_DROP;
    else
        return XDP_PASS;
}
```

Un programa XDP también puede manipular el contenido del paquete, pero lo comentaré más adelante en este capítulo.

Cada vez que un paquete de red entrante llega a la interfaz a la que está conectado, se desencadena el programa XDP. El parámetro **ctx** es un puntero a una estructura **xdp_md** que guarda los metadatos del paquete entrante. Veamos cómo usar esa estructura para examinar el contenido del paquete y llegar así a una decisión (nota del traductor: que indica cómo procesar el paquete a continuación).

### Análisis de paquetes XDP

Esta es la definición de la estructura **xdp_md**:

```c
struct xdp_md {
    __u32 data;
    __u32 data_end;
    __u32 data_meta;
    /* Below access go through struct xdp_rxq_info */
    __u32 ingress_ifindex; /* rxq->dev->ifindex */
    __u32 rx_queue_index; /* rxq->queue_index */
    __u32 egress_ifindex; /* txq->dev->ifindex */
};
```

No te dejes engañar por el tipo **\_\_u32** de los tres primeros campos, porque en realidad son punteros. El campo **data** indica la posición inicial del paquete en memoria, y **data_end** muestra la posición final del paquete. Como viste en el capítulo 6, para pasar por el verificador eBPF debes comprobar explícitamente cualquier lectura o escritura del contenido del paquete dentro del intervalo que va de data a data_end.

Hay también una región de memoria delante del paquete, entre **data_meta** y **data**, que se utiliza para almacenar metadatos sobre ese paquete. Esta región puede usarse para coordinar varios programas eBPF que pueden procesar el mismo paquete en diferentes posiciones a medida que atraviesa la pila de red.

Para ilustrar los fundamentos del análisis de un paquete de red, el código de ejemplo contiene un programa XDP llamado **ping()** que, cada vez que detecta un paquete ping (ICMP), simplemente genera una línea de traza. Este es el código de ese programa:

```c
SEC("xdp")
int ping(struct xdp_md *ctx) {
    long protocol = lookup_protocol(ctx);
    if (protocol == 1) // ICMP
    {
        bpf_printk("Hello ping");
    }
    return XDP_PASS;
}
```

Puedes ver el funcionamiento de este programa siguiendo estos pasos:

1. En el directorio _chapter8_, ejecuta **make**. Esto no solo compila el código; también adjunta el programa XDP a la interfaz de bucle local (llamada **lo**).
2. En una ventana de terminal, ejecuta **ping localhost**.
3. En otra ventana de terminal, observa la salida generada en el conducto de traza ejecutando **cat /sys/kernel/tracing/trace_pipe**.

Deberías ver que se generan aproximadamente dos líneas de traza por segundo; deberían ser como estas:

```c
ping-26622 [000] d.s11 276880.862408: bpf_trace_printk: Hello ping
ping-26622 [000] d.s11 276880.862459: bpf_trace_printk: Hello ping
ping-26622 [000] d.s11 276881.889575: bpf_trace_printk: Hello ping
ping-26622 [000] d.s11 276881.889676: bpf_trace_printk: Hello ping
ping-26622 [000] d.s11 276882.910777: bpf_trace_printk: Hello ping
ping-26622 [000] d.s11 276882.910930: bpf_trace_printk: Hello ping
```

Hay dos líneas de traza por segundo porque la interfaz de bucle local recibe tanto la solicitud de ping como la respuesta al ping.

Puedes modificar fácilmente este código para descartar los paquetes ping añadiendo una línea de código que devuelva **XDP_DROP** cuando coincida el protocolo, como se muestra a continuación:

```c
if (protocol == 1) // ICMP
{
    bpf_printk("Hello ping");
    return XDP_DROP;
}
return XDP_PASS;
```

Si lo intentas, verás una salida como la siguiente generada solo una vez por segundo en la salida de traza:

```c
ping-26639 [002] d.s11 277050.589356: bpf_trace_printk: Hello ping
ping-26639 [002] d.s11 277051.615329: bpf_trace_printk: Hello ping
ping-26639 [002] d.s11 277052.637708: bpf_trace_printk: Hello ping
```

La interfaz de bucle local recibe la solicitud de ping, el programa XDP la descarta y, por tanto, la solicitud no puede atravesar la pila de red para obtener una respuesta.

En este programa XDP, la mayor parte del trabajo se realiza en una función llamada **lookup_protocol()**, que se utiliza para determinar el tipo de protocolo de capa 4. Esto es solo un ejemplo y ¡no es una implementación de alta calidad del análisis de paquetes de red! Pero basta para que veas cómo funciona el análisis en eBPF.

Un paquete de red recibido está compuesto por una cadena de bytes, cuya estructura se muestra en la figura 8-1.

![](./figure-8-1.jpg)

_Figura 8-1. Estructura de un paquete de red IP, primero la cabecera Ethernet, después la cabecera IP y luego los datos de capa 4_

La función lookup_protocol() recibe la estructura ctx como parámetro, que guarda información sobre la posición de este paquete de red en memoria, y devuelve el tipo de protocolo que encuentra en la cabecera IP. El código es el siguiente:

```c
unsigned char lookup_protocol(struct xdp_md *ctx)
{
    unsigned char protocol = 0;
    // Las variables locales data y data_end apuntan respectivamente al inicio y al final del paquete de red.
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    // Un paquete de red debe empezar por una cabecera Ethernet.
    struct ethhdr *eth = data;
    // ¡Pero no puedes suponer simplemente que este paquete de red es lo bastante grande para contener una cabecera Ethernet! El verificador exige que lo compruebes explícitamente.
    if (data + sizeof(struct ethhdr) > data_end)
        return 0;

    // La cabecera Ethernet contiene un campo de 2 bytes que nos indica el protocolo de capa 3.
    if (bpf_ntohs(eth->h_proto) == ETH_P_IP)
    {
        // Si el tipo de protocolo indica que es un paquete IP, la cabecera IP va justo después de la cabecera Ethernet.
        struct iphdr *iph = data + sizeof(struct ethhdr);
        // No puedes suponer que haya espacio suficiente en el paquete de red para contener la cabecera IP. El verificador vuelve a exigir que lo compruebes explícitamente.
        if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) <= data_end)
            // La cabecera IP contiene el byte de protocolo que la función devolverá al llamante.
            protocol = iph->protocol;
    }
    // Return the protocol of this packet
    // 1 = ICMP
    // 6 = TCP
    // 17 = UDP
    return protocol;
}
```

La función **bpf_ntohs()** que utiliza este programa garantiza que los dos bytes estén en orden de host. Los protocolos de red usan orden de bytes big-endian, pero la mayoría de los procesadores son little-endian, lo que significa que almacenan los valores de varios bytes en un orden distinto. Esta función convierte de orden de red a orden de host (si es necesario). Siempre que extraigas un valor de un campo de un paquete de red que ocupe más de un byte, deberías utilizar esta función.

Este sencillo ejemplo muestra cómo unas pocas líneas de código eBPF pueden tener un enorme impacto en las funciones de red. No es difícil imaginar que reglas más complejas sobre qué paquetes pasar y qué paquetes descartar podrían implementar las funciones que describí al principio de esta sección: cortafuegos, protección DDoS y mitigación de vulnerabilidades de paquetes letales. Ahora consideremos qué otras funciones puede ofrecer la capacidad de modificar un paquete de red dentro de un programa eBPF.

## Equilibrado de carga y reenvío

Los programas XDP no se limitan a examinar el contenido de un paquete. También pueden modificar el contenido del paquete. Consideremos qué cuestiones estarían implicadas si quisieras crear un equilibrador de carga sencillo que transfiriera los paquetes enviados a una dirección IP específica a varios servidores backend capaces de procesar esas solicitudes.

El repositorio de GitHub (este ejemplo se basa en mi charla en la eBPF Summit de 2021 titulada ["Crear un equilibrador de carga desde cero"](https://www.youtube.com/watch?v=L3_AOFSNKK8). ¡Construye un equilibrador de carga eBPF en 15 minutos!) contiene un ejemplo como este. La configuración aquí es un conjunto de contenedores que se ejecutan en el mismo host. Hay un cliente, un equilibrador de carga y dos backends, cada uno ejecutándose en su propio contenedor. Como se muestra en la figura 8-2, el equilibrador de carga recibe tráfico del cliente y lo reenvía a uno de los dos contenedores backend.

![](./figure-8-2.jpg)

Figura 8-2. Ejemplo de configuración de un equilibrador de carga

La función de equilibrado de carga se implementa como un programa XDP adjunto a la interfaz de red eth0 del equilibrador de carga. El código de retorno de ese programa es **XDP_TX**, lo que indica que el paquete debe enviarse de vuelta por la interfaz por la que entró. Pero antes de eso, el programa debe actualizar la información de direcciones en las cabeceras del paquete.

Aunque creo que es útil como ejercicio de aprendizaje, este código de ejemplo está todavía muy, muy lejos de estar listo para producción. Por ejemplo, utiliza direcciones codificadas en el código, y supone que la configuración exacta de direcciones IP es la que se muestra en la figura 8-2. Supone que el único tráfico TCP que recibe es la solicitud procedente del cliente o la respuesta al cliente. También se aprovecha de cómo Docker establece las direcciones MAC virtuales, utilizando la dirección IP de cada contenedor como los últimos cuatro bytes de la dirección MAC de la interfaz Ethernet virtual de cada contenedor. Desde el punto de vista del contenedor, esa interfaz Ethernet virtual se llama eth0.

Aunque creo que este es un ejercicio de aprendizaje muy útil, este código de ejemplo está muy lejos de un entorno de producción real. Por ejemplo, utiliza direcciones codificadas en el código y supone que la configuración de direcciones IP es exactamente la misma que la mostrada en la figura 8-2. También supone que el tráfico TCP que recibe se limita a las solicitudes procedentes del cliente o a las respuestas destinadas al cliente. Además, aprovecha cómo Docker establece las direcciones MAC virtuales para hacer trampa, utilizando la dirección IP de cada contenedor como los últimos cuatro bytes de la dirección MAC de la interfaz Ethernet virtual de cada contenedor. Desde el punto de vista del contenedor, esa interfaz Ethernet virtual se llama eth0.

A continuación se muestra el programa XDP del código de ejemplo de equilibrador de carga:

```c
SEC("xdp_lb")
int xdp_load_balancer(struct xdp_md *ctx)
{
    // La primera parte de esta función es en realidad igual que en el ejemplo anterior: localiza la cabecera Ethernet del paquete y luego la cabecera IP.
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if (data + sizeof(struct ethhdr) > data_end)
        return XDP_ABORTED;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return XDP_PASS;

    struct iphdr *iph = data + sizeof(struct ethhdr);
    if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) > data_end)
        return XDP_ABORTED;
    // Esta vez solo procesará paquetes TCP, y pasará cualquier otro paquete recibido a la pila de red como si no hubiera ocurrido nada.
    if (iph->protocol != IPPROTO_TCP)
        return XDP_PASS;
    // Aquí hay que comprobar la dirección IP de origen. Si el paquete no procede del cliente, supongo que es una respuesta destinada al cliente.
    if (iph->saddr == IP_ADDRESS(CLIENT))
    {
        // Este código genera una elección pseudoaleatoria entre el backend A y el B.
        char be = BACKEND_A;
        if (bpf_get_prandom_u32() % 2)
            be = BACKEND_B;
        // Actualiza las direcciones IP y MAC de destino para que coincidan con el backend elegido...
        iph->daddr = IP_ADDRESS(be);
        eth->h_dest[5] = be;
    }
    else
    {
        // ......o bien, si es una respuesta procedente del backend (si no procede del cliente, esa es la suposición aquí), actualiza las direcciones IP y MAC de destino para que coincidan con el cliente.
        iph->daddr = IP_ADDRESS(CLIENT);
        eth->h_dest[5] = CLIENT;
    }
    // Vaya adonde vaya este paquete, hay que actualizar la dirección de origen para que parezca que el paquete procede del equilibrador de carga.
    iph->saddr = IP_ADDRESS(LB);
    eth->h_source[5] = LB;
    iph->check = iph_csum(iph);
    return XDP_TX;
}
```

La cabecera IP contiene una suma de comprobación calculada a partir de su contenido y, dado que tanto la dirección IP de origen como la de destino se han actualizado, también es necesario recalcular y sustituir la suma de comprobación de este paquete.

> Nota
>
> Dado que este es un libro sobre eBPF y no sobre redes, no he profundizado en detalles como por qué hay que actualizar las direcciones IP y MAC, o qué ocurriría si no se actualizaran. Si te interesa, lo explico en detalle en [el vídeo de YouTube de mi charla en la eBPF Summit](https://www.youtube.com/watch?v=L3_AOFSNKK8), en el que escribí originalmente este código de ejemplo.

Como en el ejemplo anterior, el fichero Makefile no solo contiene instrucciones para compilar el código, sino también instrucciones para usar **bpftool** para cargar el programa XDP y adjuntarlo a una interfaz, así:

```c
xdp: $(BPF_OBJ)
    bpftool net detach xdpgeneric dev eth0
    rm -f /sys/fs/bpf/$(TARGET)
    bpftool prog load $(BPF_OBJ) /sys/fs/bpf/$(TARGET)
    bpftool net attach xdpgeneric pinned /sys/fs/bpf/$(TARGET) dev eth0
```

Esta instrucción make debe ejecutarse dentro del contenedor del equilibrador de carga, de modo que **eth0** corresponda a su interfaz Ethernet virtual. Esto plantea una interesante cuestión: el programa eBPF se carga en el núcleo, y solo hay un núcleo; pero el punto de adjunción puede estar dentro de un espacio de nombres de red concreto y solo ser visible dentro de ese espacio de nombres de red. (Si quieres explorar esto, prueba [el desafío CTF 3 de la eBPF Summit 2022](https://github.com/isovalent/eBPF-Summit-2022-CTF). No te voy a hacer spoiler en el libro, pero puedes ver la solución en [la guía de Duffie Cooley y de mí](https://www.youtube.com/watch?v=CBUIy0FzxFY).)

## Descarga XDP (XDP Offloading)

El concepto de XDP surgió de una discusión especulativa sobre lo útil que sería poder ejecutar un programa eBPF en la tarjeta de red, de modo que se pudiera decidir sobre un paquete antes de que entrara en la pila de red del núcleo. (Consulta [la charla de Daniel Borkmann «Little Helper Minions for Scaling Microservices»](https://www.youtube.com/watch?v=99jUcLt3rSk&feature=youtu.be), que incluye la historia de eBPF y en la que cuenta esta anécdota.) Algunas tarjetas de red admiten la funcionalidad completa de descarga XDP y realmente pueden ejecutar programas eBPF en su propio procesador para procesar los paquetes entrantes. Esto se ilustra en la figura 8-3.

![](./figure-8-3.jpg)

_Figura 8-3. Una tarjeta de red con soporte de descarga XDP puede procesar, descartar y retransmitir paquetes sin que la CPU del host tenga que hacer ningún trabajo_

Esto significa que los paquetes descartados o redirigidos de vuelta desde la misma interfaz física (como en los ejemplos de descarte de paquetes y equilibrado de carga de este capítulo) nunca los verá el núcleo del host, y tampoco se utilizarán ciclos de CPU del host para procesar esos paquetes, porque todo el trabajo se realiza en la tarjeta de red.

Incluso si la tarjeta de red física no admite la descarga XDP completa, muchos controladores de NIC admiten el gancho XDP, lo que puede minimizar la copia de memoria que necesita un programa eBPF para procesar un paquete. (Cilium mantiene en su [Guía de referencia de BPF y XDP](https://docs.cilium.io/en/v1.12/bpf/) una [lista de controladores compatibles con XDP](https://docs.cilium.io/en/latest/bpf/progtypes/#xdp).)

Esto puede aportar ventajas de rendimiento significativas y hacer que funciones como el equilibrado de carga se ejecuten de forma muy eficiente en hardware genérico. (Ceznam compartió en esta entrada de blog los datos de mejora de rendimiento que vio su equipo al probar un equilibrador de carga basado en eBPF.)

Ya has aprendido a usar XDP para procesar paquetes de red entrantes y a acceder a ellos en cuanto llegan a tu ordenador. eBPF también puede utilizarse para procesar tráfico en otros puntos de la pila de red, independientemente de su dirección. Sigamos pensando en los programas eBPF adjuntos en el subsistema TC.

## Control de tráfico (TC)

Menciono el control de tráfico en el capítulo anterior. Cuando un paquete de red llega a este punto de adjunción, existirá en la memoria del núcleo en forma de **sk_buff**. Un programa eBPF adjunto en el subsistema TC recibe un puntero a la estructura sk_buff como parámetro de contexto.

> Nota
>
> Puede que te preguntes por qué los programas XDP no utilizan la misma estructura en su contexto. La respuesta es que el gancho XDP se produce antes de que los datos de red lleguen a la pila de red y antes de que se cree la estructura **sk_buff**.

El subsistema TC está diseñado para regular cómo se programan los flujos de tráfico de red. Por ejemplo, puede que quieras limitar el ancho de banda disponible para cada aplicación para que todas tengan una oportunidad justa. Pero al programar un paquete individual, el ancho de banda no es un término con mucho sentido, porque se refiere a la cantidad media de datos enviada o recibida. Una aplicación concreta puede tener ráfagas de tráfico con mucha facilidad, o bien otra aplicación puede ser muy sensible a la latencia de red, por lo que TC puede ejercer un control más fino sobre cómo se procesan los paquetes y su prioridad. (Para conocer TC y sus conceptos de forma más completa, te recomiendo el artículo de Quentin Monnet [«Understanding tc ‘direct action’ mode for BPF»](https://qmonnet.github.io/whirl-offload/2020/04/11/tc-bpf-direct-action/).)

Los programas eBPF se introdujeron para ofrecer un control personalizado sobre los algoritmos utilizados dentro de TC. Pero como los programas eBPF pueden manipular, descartar o redirigir paquetes, también pueden utilizarse como bloques de construcción para comportamientos de red complejos.

Un flujo de tráfico de red dado en la pila de red tiene dos direcciones: _entrada_ (ingress, desde una interfaz de red) o *salida* (egress, hacia una interfaz de red). Un programa eBPF puede adjuntarse en cualquiera de las dos direcciones y solo afecta al tráfico en esa dirección. A diferencia de XDP, pueden adjuntarse varios programas eBPF y se procesan en secuencia.

El control de tráfico tradicional se divide en *clasificadores* y *operaciones* separadas; los clasificadores clasifican paquetes según ciertas reglas, mientras que las operaciones deciden cómo procesar un paquete según la salida del clasificador. Puede haber una serie de clasificadores, todos definidos como parte de una _qdisc_ o disciplina de colas (queuing discipline).

Los programas eBPF se adjuntan como clasificadores, pero también pueden decidir qué acción tomar dentro del mismo programa. Esa acción está representada por el valor de retorno del programa (cuyo valor está definido en _linux/pkt_cls.h_):

- **TC_ACT_SHOT** indica al núcleo que descarte el paquete.
- **TC_ACT_UNSPEC** se comporta como si el programa eBPF aún no se hubiera ejecutado sobre este paquete (por tanto, se pasará al siguiente clasificador de la secuencia, si lo hay).
- **TC_ACT_OK** indica al núcleo que pase el paquete a la siguiente capa de la pila de red.
- **TC_ACT_REDIRECT** envía el paquete a la ruta de entrada o salida de un dispositivo de red diferente.

Veamos algunos ejemplos sencillos de programas que pueden adjuntarse en TC. El primer programa simplemente genera una línea de información de traza y luego indica al núcleo que descarte el paquete:

```c
int tc_drop(struct __sk_buff *skb) {
    bpf_trace_printk("[tc] dropping packet\n");
    return TC_ACT_SHOT;
}
```

Ahora consideremos cómo descartar solo un subconjunto de paquetes. Este ejemplo descarta paquetes de solicitud ICMP (ping), muy similar al ejemplo XDP que vimos antes en este capítulo:

```c
int tc(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (is_icmp_ping_request(data, data_end)) {
        struct iphdr *iph = data + sizeof(struct ethhdr);
        struct icmphdr *icmp = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
        bpf_trace_printk("[tc] ICMP request for %x type %x\n", iph->daddr, icmp->type);
        return TC_ACT_SHOT;
    }
    return TC_ACT_OK;
}
```

La estructura **sk_buff** tiene punteros al inicio y al final de los datos del paquete, muy similar a la estructura **xdp_md**, y el proceso de análisis del paquete es en gran medida el mismo. Igualmente, para pasar la verificación, debes comprobar explícitamente que cualquier acceso a los datos se encuentra dentro del intervalo entre **data** y **data_end**.

Puede que te preguntes por qué usar TC para implementar una funcionalidad si XDP ya la implementa. Una buena razón es que puedes usar un programa TC para procesar tráfico de salida, mientras que XDP solo puede procesar tráfico de entrada. Otro motivo es que, como XDP se desencadena en cuanto llega un paquete, en ese momento aún no existe la estructura de datos del núcleo **sk_buff** asociada al paquete. Si un programa eBPF está interesado en la **sk_buff** que el núcleo crea para ese paquete, o quiere manipularla, el punto de conexión TC es el adecuado.

> Nota
>
> Para entender mejor la diferencia entre los programas eBPF XDP y TC, lee la sección "Tipos de programa" en [la Guía de referencia de BPF y XDP](https://docs.cilium.io/en/latest/bpf/#program-types) del proyecto Cilium.

Ahora veamos un ejemplo que no se limita a descartar ciertos paquetes. Este ejemplo puede reconocer una solicitud de ping recibida y responder con una respuesta a ping:

```c
int tc_pingpong(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    // La función is_icmp_ping_request() analiza el paquete y comprueba no solo si es un mensaje ICMP, sino también si es una solicitud echo (ping).
    if (!is_icmp_ping_request(data, data_end)) {
        return TC_ACT_OK;
    }

    struct iphdr *iph = data + sizeof(struct ethhdr);
    struct icmphdr *icmp = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
    // Como esta función enviará una respuesta al remitente, hay que intercambiar las direcciones de origen y destino. (Si quieres conocer los detalles, puedes leer el código de ejemplo, que también incluye la actualización de la suma de comprobación de la cabecera IP).
    swap_mac_addresses(skb);
    swap_ip_addresses(skb);

    // Change the type of the ICMP packet to 0 (ICMP Echo Reply) (was 8 for ICMP Echo request)
    // Cambiando el campo de tipo de la cabecera ICMP, se convierte en una respuesta echo.
    update_icmp_type(skb, 8, 0);

    // Redirecting a clone of the modified skb back to the interface it arrived on
    // Esta función auxiliar envía de vuelta un clon del paquete por la interfaz que recibió el paquete (skb->ifindex).
    bpf_clone_redirect(skb, skb->ifindex, 0);
    // Como la función auxiliar clona el paquete antes de enviar la respuesta, el paquete original debe descartarse.
    return TC_ACT_SHOT;
}
```

En circunstancias normales, una solicitud de ping la procesaría más adelante la pila de red del núcleo, pero este pequeño ejemplo demuestra cómo implementar de forma más amplia la sustitución de funciones de red con eBPF.

Hoy en día, muchas funciones de red las procesan servicios en el espacio de usuario, pero si pueden sustituirse por programas eBPF, probablemente se mejore enormemente el rendimiento. Un paquete procesado en el núcleo no necesita atravesar otras partes de la pila de red; no necesita transferirse al espacio de usuario para su procesamiento, y la respuesta tampoco necesita volver al núcleo. Más importante aún, ambos pueden ejecutarse en paralelo: un programa eBPF puede devolver **TC_ACT_OK** para cualquier paquete que necesite un procesamiento complejo que él mismo no pueda realizar, de modo que pueda pasar normalmente al servicio en espacio de usuario.

Para mí, este es un aspecto importante de la implementación de funciones de red en eBPF. A medida que evoluciona la plataforma eBPF (por ejemplo, los núcleos recientes permiten programas de un millón de instrucciones), se hace posible implementar en el núcleo funciones de red cada vez más complejas. Las partes de eBPF aún no implementadas aún pueden ser procesadas por la pila de red tradicional del núcleo o por el espacio de usuario. Con el tiempo, cada vez más funciones pueden transferirse del espacio de usuario al núcleo, y la flexibilidad y el dinamismo de eBPF significan que no tienes que esperar a que se conviertan en parte de una distribución del núcleo. Puedes cargar una implementación eBPF de inmediato, como comenté en el capítulo 1.

Volveré a hablar de la implementación de funciones de red en la sección «eBPF y redes en Kubernetes». Pero antes, consideremos otro caso de uso compatible con eBPF: examinar el contenido descifrado del tráfico cifrado.

## Cifrado y descifrado de paquetes

Si una aplicación utiliza cifrado para proteger los datos que envía o recibe, los datos estarán en texto plano antes del cifrado o después del descifrado. Recuerda que eBPF puede adjuntar programas en prácticamente cualquier lugar del ordenador, así que si puedes engancharte a un punto en el que los datos se estén transmitiendo pero aún no se hayan cifrado, o justo después de haber sido descifrados, eso permitirá a tu programa eBPF observar los datos en texto plano. Sin necesidad de proporcionar ningún certificado para descifrar el tráfico, como hacen las herramientas tradicionales de inspección SSL.

En muchos casos, las aplicaciones utilizan bibliotecas de espacio de usuario como OpenSSL o BoringSSL para cifrar datos. En este caso, el tráfico ya está cifrado cuando llega al socket, que es la frontera entre espacio de usuario y núcleo para el tráfico de red. Si quieres trazar estos datos en forma no cifrada, puedes usar programas eBPF adjuntos en el lugar correcto del código de espacio de usuario.

### Bibliotecas SSL de espacio de usuario

Un método habitual para trazar el contenido descifrado de paquetes cifrados es engancharte a llamadas a bibliotecas de espacio de usuario como OpenSSL o BoringSSL. Las aplicaciones que utilizan OpenSSL envían datos cifrados llamando a la función **SSL_write()** y utilizan **SSL_read()** para recuperar en texto plano los datos recibidos cifrados a través de la red. Al enganchar programas eBPF a estas funciones mediante uprobes, la aplicación puede observar en texto plano, antes del cifrado o después del descifrado, los datos *en cualquier aplicación que utilice esta biblioteca compartida*. Y no se necesita ninguna clave, porque la propia aplicación ya las ha proporcionado.

En el proyecto Pixie hay un ejemplo bastante sencillo llamado [openssl-tracer](https://github.com/pixie-io/pixie-demos/tree/410447afd6e566050e8bbf4060c66d76660cb30b/openssl-tracer), en el que los programas eBPF se encuentran en un fichero llamado _openssl_tracer_bpf_funcs.c_. (El ejemplo también viene acompañado de una entrada de blog en [https://blog.px.dev/ebpf-openssl-tracing](https://blog.px.dev/ebpf-openssl-tracing).) A continuación se muestra la parte de ese código que utiliza un búfer perf para enviar datos al espacio de usuario (similar a los ejemplos anteriores de este libro):

```c
static int process_SSL_data(struct pt_regs* ctx, uint64_t id, enum ssl_data_event_type type, const char* buf) {
    ...
    bpf_probe_read(event->data, event->data_len, buf);
    tls_events.perf_submit(ctx, event, sizeof(struct ssl_data_event_t));
    return 0;
}
```

Puedes ver que, usando la función auxiliar **bpf_probe_read()**, los datos del búfer buf se leen en una estructura **event**, y luego esa estructura **event** se envía al búfer perf.

Si estos datos se envían al espacio de usuario, tenemos motivos para pensar que deben estar en formato no cifrado. Entonces, ¿de dónde se obtiene este búfer de datos? Puedes resolver esta cuestión mirando dónde se llama a la función **process_SSL_data()**. Se llama en dos sitios: uno donde se leen los datos y otro donde se escriben. La figura 8-4 muestra lo que ocurre cuando se leen datos que llegan a la máquina en forma cifrada.

Al leer datos, debes proporcionar a **SSL_read()** un puntero a un búfer que, cuando la función retorne, contendrá los datos no cifrados. Al igual que con los kprobes, los parámetros de entrada de la función (incluido el puntero al búfer) solo pueden utilizarlos una uprobe adjunta al punto de entrada, porque los registros en los que residen probablemente se sobrescriban durante la ejecución de la función. Los datos del búfer no están disponibles hasta que la función sale, momento en el que puedes usar una uretprobe para leer los datos.

![](./figure-8-4.jpg)

_Figura 8-4. El programa eBPF engancha uprobes en la entrada y la salida de SSL_read() para poder leer los datos no cifrados desde el puntero al búfer_

Por tanto, este ejemplo sigue el patrón habitual de kprobes y uprobes (como se muestra en la figura 8-4), es decir, la sonda de entrada usa un mapa para almacenar temporalmente los parámetros de entrada y la sonda de salida puede obtenerlos de ahí. Empecemos por el programa eBPF adjunto al inicio de **SSL_read()** y veamos el código que implementa esta funcionalidad:

```c
// Function signature being probed:
// int SSL_read(SSL *s, void *buf, int num)
int probe_entry_SSL_read(struct pt_regs* ctx) {
    uint64_t current_pid_tgid = bpf_get_current_pid_tgid();
    ...
    // Como indica el comentario de la función, el puntero al búfer es el segundo parámetro de la función SSL_read(), a la que se adjuntará esta sonda. La macro PT_REGS_PARM2 obtiene ese parámetro del contexto.
    const char* buf = (const char*)PT_REGS_PARM2(ctx);
    // El puntero al búfer se almacena en un mapa hash cuya clave es el ID de proceso e hilo actual, obtenido al inicio de la función con la función auxiliar bpf_get_current_pid_tgid().
    active_ssl_read_args_map.update(&current_pid_tgid, &buf);
    return 0;
}
```

Este es el programa correspondiente de la sonda de salida:

```c
int probe_ret_SSL_read(struct pt_regs* ctx) {
    uint64_t current_pid_tgid = bpf_get_current_pid_tgid();
    ...
    // Tras buscar el ID de proceso e hilo actual, obtén el puntero al búfer del mapa hash usando ese ID como clave.
    const char** buf = active_ssl_read_args_map.lookup(&current_pid_tgid);
    if (buf != NULL) {
        // Si no es un puntero nulo, llama a process_SSL_data(), esa función que viste antes, que usa el búfer perf para enviar los datos de ese búfer al espacio de usuario.
        process_SSL_data(ctx, current_pid_tgid, kSSLRead, *buf);
    }
    // Limpia la entrada del mapa hash, porque cada llamada de entrada debe emparejarse con una de salida.
    active_ssl_read_args_map.delete(&current_pid_tgid);
    return 0;
}
```

Este ejemplo muestra cómo trazar la versión en texto plano de los datos cifrados que envía y recibe una aplicación de espacio de usuario. El trazado en sí se adjunta a la biblioteca de espacio de usuario, y no puede garantizarse que cada aplicación vaya a utilizar una biblioteca SSL determinada. El proyecto BCC contiene una herramienta llamada [sslsniff](https://github.com/iovisor/bcc/blob/master/tools/sslsniff.py), que también admite GnuTLS y NSS. Pero si la aplicación de alguien utiliza otra biblioteca de cifrado (o incluso si elige «cifrarlo tú mismo»), entonces las uprobes simplemente no tienen el punto de enganche correcto, y estas herramientas de trazado no funcionarán.

También hay motivos más habituales por los que este método basado en uprobes puede no tener éxito. A diferencia del núcleo (solo hay un núcleo por cada máquina [virtual]), el código de biblioteca de espacio de usuario puede tener varias copias. Si utilizas contenedores, cada contenedor puede tener su propio conjunto de dependencias de bibliotecas. Puedes enganchar uprobes a estas bibliotecas, pero debes especificar la copia correcta para el contenedor concreto que quieres trazar. Otra posibilidad es que la aplicación esté enlazada estáticamente, en lugar de utilizar una biblioteca dinámica compartida, de modo que sea un ejecutable independiente.

## eBPF y redes en Kubernetes

Aunque este libro no trata sobre Kubernetes, la aplicación de eBPF en redes en Kubernetes es muy extensa y ilustra bien cómo usar esta plataforma para personalizar la pila de red.

En un entorno Kubernetes, las aplicaciones se despliegan en _pod_. Cada pod está formado por uno o varios contenedores que comparten el espacio de nombres del núcleo y el cgroup, lo que aísla los pods entre sí y del host en el que se ejecutan.

En un entorno Kubernetes, las aplicaciones se despliegan en _Pod_. Cada Pod es un conjunto de uno o más contenedores que comparten el espacio de nombres del núcleo y el cgroup, y aísla los Pod entre sí y del host en el que se ejecutan.

En particular (en lo que respecta a este capítulo), un pod suele tener su propio espacio de nombres de red y dirección IP. (Un pod puede ejecutarse en el espacio de nombres de red del host, de modo que comparta la dirección IP del host, pero normalmente no se hace así, a menos que la aplicación que se ejecuta en el pod tenga una buena razón para necesitarlo.) Esto significa que el núcleo establece un conjunto de estructuras de pila de red para ese espacio de nombres, separado de las estructuras de pila de red del host y de otros pods. Como se muestra en la figura 8-5, el pod se conecta al host mediante Ethernet virtual y se le asigna su propia dirección IP.

![](./figure-8-5.jpg)

_Figura 8-5. Ruta de red en Kubernetes_

Como se puede ver en la figura 8-5, un paquete enviado desde fuera de la máquina a un pod de aplicación debe atravesar la pila de red del host, la conexión Ethernet virtual y entrar en el espacio de nombres de red del pod, y luego atravesar la pila de red hasta llegar a la aplicación.

Ambas pilas de red se ejecutan en el mismo núcleo, por lo que en realidad un paquete debe someterse dos veces al mismo procesamiento. Cuanto más código debe recorrer un paquete de red, mayor es la latencia, por lo que si se puede acortar la ruta de red existe la posibilidad de mejorar el rendimiento.

Como se muestra en la figura 8-6, soluciones de red basadas en eBPF como Cilium pueden engancharse a la pila de red y así sobrescribir el comportamiento de red original del núcleo.

![](./figure-8-6.jpg)

_Figura 8-6. Uso de eBPF para evitar el procesamiento de iptables y conntrack_

En particular, eBPF puede usar soluciones más eficientes para sustituir iptables y conntrack en la gestión de reglas de red y el seguimiento de conexiones. Hablemos de por qué esto puede mejorar significativamente el rendimiento en Kubernetes.

### Evitar iptables

Kubernetes tiene un componente llamado kube-proxy que implementa el comportamiento de equilibrado de carga, permitiendo que múltiples Pod satisfagan las solicitudes a un servicio. Esto se implementa usando reglas iptables.

Kubernetes ofrece a los usuarios la posibilidad de elegir qué solución de red utilizar mediante la interfaz de red de contenedores (CNI). Algunos complementos CNI utilizan reglas iptables para implementar políticas de red L3/L4 en Kubernetes; es decir, las reglas iptables indican si un paquete debe descartarse porque no cumple la política de red.

Aunque iptables es eficaz para redes tradicionales (precontainer, previas a contenedores), tiene algunos puntos débiles cuando se usa en Kubernetes. En este entorno, los pods y sus direcciones IP cambian dinámicamente, y cada vez que se añade o elimina un pod, hay que reescribir por completo las reglas iptables, lo que afecta al rendimiento en ejecuciones a gran escala. (Xie Haibin y Quinton Hoole describieron en una [charla](https://www.youtube.com/watch?t=863&v=4-pawkiazEg&feature=youtu.be) en la KubeCon de 2017 que actualizar las reglas iptables para 20.000 servicios una sola vez podría llevar 5 horas).

La actualización de iptables no es el único problema de rendimiento: buscar reglas requiere una búsqueda lineal en la tabla, que es una operación O(n) y crece linealmente con el número de reglas.

Cilium utiliza mapas de tabla hash eBPF para almacenar reglas de políticas de red, seguimiento de conexiones y tablas de búsqueda del equilibrador de carga, y puede sustituir a kube-proxy basado en iptables. Buscar una entrada en una tabla hash e insertar una nueva entrada son ambas operaciones aproximadamente O(1), lo que significa que escalan mucho mejor.

Puedes conocer las mejoras de rendimiento de referencia así logradas en el [blog](https://cilium.io/blog/2021/05/11/cni-benchmark/) de Cilium. En el mismo artículo verás que Calico (otro CNI con opción eBPF) también consigue mejor rendimiento cuando eliges su implementación eBPF en lugar de iptables. eBPF ofrece el mecanismo de mejor rendimiento para despliegues de Kubernetes escalables y dinámicos.

### Coordinar programas de red

Una implementación de red compleja como Cilium no puede escribirse como un único programa eBPF. Como se muestra en la figura 8-7, ofrece múltiples programas eBPF distintos que se enganchan a diferentes partes del núcleo y su pila de red.

![](./figure-8-7.jpg)

_Figura 8-7. Cilium está formado por múltiples programas eBPF coordinados que se enganchan a diferentes puntos del núcleo_

En general, Cilium intercepta el tráfico lo antes posible para acortar la ruta de procesamiento de cada paquete. La información que sale de un pod de aplicación se intercepta en la capa de socket, lo más cerca posible de la aplicación. Los paquetes entrantes de la red externa se interceptan usando XDP. Entonces, ¿cuáles son los puntos de adjunción?

Cilium admite diferentes modos de conexión en red para adaptarse a diferentes entornos. La descripción completa de esto queda fuera del alcance de este libro (puedes encontrar más información en [Cilium.io](https://cilium.io/)), pero aquí daré un breve resumen para que puedas entender por qué hay tantos programas eBPF diferentes.

Cilium tiene un modo de red sencillo y plano, en el que asigna direcciones IP a todos los Pod del clúster desde el mismo CIDR y enruta el tráfico directamente entre ellos. Además, hay diferentes modos de túnel. En modo túnel, el tráfico destinado a un Pod en un nodo diferente se encapsula en un mensaje que se envía a la dirección IP del nodo de destino, donde se desencapsula y se da el último salto hasta el Pod. Según sea el destino del paquete un contenedor local, el host local, otro host de esta red o un túnel, se invocarán diferentes programas eBPF para procesar el tráfico.

En la figura 8-7 puedes ver múltiples programas TC procesando tráfico que entra y sale de diferentes dispositivos. Estos dispositivos representan las interfaces de red reales y virtuales por las que puede fluir un paquete:

- Interfaz de la red de Pod (un extremo de la conexión Ethernet virtual entre el Pod y el host)
- Interfaz del túnel de red
- Interfaz del dispositivo de red físico del host
- Interfaz de red propia del host

> Nota
>
> Si te interesa saber más sobre cómo fluyen los paquetes en Cilium, Arthur Chiao escribió esta entrada de blog detallada e interesante: [«Life of a Packet in Cilium: Discovering the Pod-to-Service Traffic Path and BPF Processing Logics»](https://arthurchiao.art/blog/cilium-life-of-a-packet-pod-to-service/).

Los diferentes programas eBPF adjuntos en diferentes puntos del núcleo se comunican usando mapas eBPF y los metadatos adjuntos al paquete de red cuando fluye por la pila de red (esto lo comenté cuando hablé del acceso a paquetes de red en el ejemplo XDP). Estos programas no se limitan a enrutar paquetes a su destino; también se utilizan para descartar paquetes según la política de red (como viste en el ejemplo anterior).

### Aplicación de políticas de red

Al principio de este capítulo ya has visto cómo los programas eBPF descartan paquetes, lo que significa que simplemente no pueden llegar a su destino. Esta es la base de la aplicación de políticas de red, y tanto si consideramos un cortafuegos «tradicional» como uno nativo en la nube, conceptualmente es lo mismo. La política decide si se descarta un paquete en función de la información de origen y/o destino del paquete.

En un entorno tradicional, las direcciones IP se asignan a un servidor concreto durante largos periodos, pero en Kubernetes las direcciones IP cambian dinámicamente, y es muy probable que una dirección asignada hoy a un Pod de una aplicación concreta mañana se reutilice en una aplicación completamente distinta. Por eso los cortafuegos tradicionales no son muy eficaces en un entorno cloud-native (nativo en la nube). No es realista redefinir manualmente las reglas de cortafuegos cada vez que cambia una dirección IP.

En su lugar, Kubernetes admite el concepto de recurso NetworkPolicy, que define reglas de cortafuegos según las etiquetas de un Pod concreto en lugar de según su dirección IP. Aunque este tipo de recurso es una funcionalidad nativa de Kubernetes, en realidad no lo implementa el propio Kubernetes. En su lugar, esta funcionalidad se delega a cualquier complemento CNI que utilices. Si el CNI que eliges no admite el recurso NetworkPolicy, cualquier regla que hayas configurado se ignorará. Por otra parte, los CNI pueden configurar libremente recursos personalizados, lo que permite una configuración de políticas de red más compleja que la permitida por la definición nativa de Kubernetes. Por ejemplo, Cilium admite reglas de políticas de red basadas en DNS, de modo que puedes definir si se permite tráfico según el nombre DNS (por ejemplo, «example.com») en lugar de según la dirección IP. También puedes definir políticas para diversos protocolos de capa 7, por ejemplo permitir o denegar llamadas HTTP GET a una URL concreta, pero no permitir llamadas POST.

> Nota
>
> El laboratorio práctico gratuito de Isovalent [«Introducción a Cilium»](https://isovalent.com/labs/getting-started-with-cilium/) te guiará en la definición de políticas de red de capas 3/4 y 7. Otro recurso muy útil es el editor de políticas de red de [networkpolicy.io](https://networkpolicy.io/), que puede mostrar visualmente el efecto de las políticas de red.

Como comenté antes en este capítulo, las reglas iptables pueden utilizarse para descartar tráfico, y esa es también la forma en que algunos CNI implementan las reglas NetworkPolicy de Kubernetes. Cilium utiliza programas eBPF para descartar el tráfico que no cumple el conjunto de reglas actual. En secciones anteriores de este capítulo ya hemos visto ejemplos de descarte de paquetes, y espero que ya tengas una idea aproximada de cómo funciona este enfoque.

Cilium usa identidades de Kubernetes para determinar si se aplica una regla de política de red concreta. Las etiquetas definen qué pods forman parte de un servicio de Kubernetes, y del mismo modo, las etiquetas también definen la identidad de seguridad de Cilium para un pod. Las tablas hash eBPF indexadas por estas identidades de servicio permiten una búsqueda de reglas muy eficiente.

### Conexiones cifradas

Muchas organizaciones exigen proteger sus despliegues y datos de usuario cifrando el tráfico entre aplicaciones. Esto puede implementarse escribiendo código en cada aplicación para garantizar que establezcan conexiones seguras, normalmente usando el protocolo mutual Traffic Layer Security (mTLS) como base para conexiones HTTP o gRPC. Establecer estas conexiones requiere primero determinar la identidad de las aplicaciones en ambos extremos de la conexión (normalmente intercambiando certificados), y luego cifrar el flujo de datos entre ellas.

En Kubernetes, la exigencia puede descargarse de la aplicación a la capa de malla de servicios (service mesh) o a la propia red subyacente. Una discusión completa sobre mallas de servicios queda fuera del alcance de este libro, pero puede que te interese un artículo que escribí sobre una nueva pila de protocolos: [«Cómo eBPF simplifica la malla de servicios»](https://thenewstack.io/how-ebpf-streamlines-the-service-mesh/). Aquí centremos la atención en la capa de red, y en cómo eBPF desplaza las exigencias de cifrado hacia el núcleo.

La forma más sencilla de garantizar el cifrado del tráfico dentro de un clúster de Kubernetes es usar cifrado transparente. Se llama «transparente» porque se realiza por completo en la capa de red y, desde el punto de vista operativo, es muy ligero. La propia aplicación no necesita saber nada del cifrado ni establecer una conexión HTTPS; este método tampoco requiere ejecutar ningún componente de infraestructura adicional bajo Kubernetes.

Actualmente hay dos protocolos de cifrado del núcleo de uso común: IPsec y WireGuard^(R)^, y tanto Cilium como el CNI Calico admiten ambos protocolos en redes Kubernetes. Discutir las diferencias entre estos dos protocolos queda fuera del alcance de este libro, pero la idea clave es que establecen un túnel seguro entre dos máquinas. El CNI puede elegir conectar los endpoints eBPF de los pod a través de ese túnel seguro.

> Nota
>
> En el [blog de Cilium](https://cilium.io/blog/2021/05/20/cilium-110/#wireguard) hay un buen artículo que explica cómo Cilium usa WireGuard^(R)^ e IPsec para proporcionar tráfico cifrado entre nodos. Este artículo también presenta brevemente las características de rendimiento de ambos.

El túnel seguro se establece usando las identidades de los nodos en ambos extremos. Estas identidades las gestiona Kubernetes, por lo que la carga de gestión para el operador es pequeña. Para muchos usos esto es suficiente, porque garantiza que todo el tráfico de red del clúster esté cifrado. El cifrado transparente también puede usarse sin modificar junto con las políticas de red (NetworkPolicy), que usan identidades de Kubernetes para gestionar si el tráfico puede fluir entre diferentes endpoints del clúster.

Algunas empresas ejecutan entornos multiinquilino que requieren límites sólidos entre inquilinos y deben usar certificados para identificar cada endpoint de aplicación. Tratar este problema en cada aplicación es una carga grande, por lo que recientemente se ha descargado a la capa de malla de servicios, pero esto requiere desplegar todo un conjunto de componentes adicionales, lo que causa consumo adicional de recursos, latencia y complejidad operativa.

eBPF actualmente está haciendo posible un [nuevo enfoque](https://isovalent.com/blog/post/cilium-service-mesh/#h-mtls-for-any-network-protocol), que se basa en el cifrado transparente pero usa TLS para el intercambio inicial de certificados y la verificación de endpoints, de modo que la identidad puede representar una única aplicación, en lugar del nodo en el que se ejecuta, como se muestra en la figura 8-8.

![](./figure-8-8.jpg)

_Figura 8-8. Cifrado transparente entre identidades de aplicación verificadas_

Una vez completado el paso de verificación de identidad, IPsec o WireGuard^(R)^ en el núcleo se utilizará para cifrar el tráfico entre esas aplicaciones. Esto tiene muchas ventajas. Permite que herramientas de terceros de gestión de certificados e identidad (como cert-manager o SPIFFE/SPIRE) se encarguen de la parte de autenticación de identidad, mientras que la red se encarga del cifrado, por lo que es totalmente transparente para la aplicación. Cilium admite la definición de NetworkPolicy que especifica endpoints mediante ID de SPIFFE (y no solo etiquetas de Kubernetes). Quizá lo más importante es que este método puede usarse para cualquier protocolo que se transmita en un paquete IP. En comparación con mTLS, que solo es aplicable a conexiones basadas en TCP, esto es un gran avance.

Este libro no tiene espacio suficiente para profundizar en todas las estructuras internas de Cilium, pero espero que esta parte te ayude a entender cómo eBPF se ha convertido en una potente plataforma para construir funciones de red complejas, como un CNI de Kubernetes totalmente funcional.

## Resumen

En este capítulo has visto cómo los programas eBPF se conectan a diversos puntos distintos de la pila de red. He mostrado ejemplos de procesamiento básico de paquetes, y espero que estos ejemplos te ayuden a entender cómo eBPF crea potentes funciones de red. También has visto algunos ejemplos reales de estas funciones de red, como el equilibrado de carga, los cortafuegos, la mitigación de seguridad y las redes en Kubernetes.

## Ejercicios y lecturas adicionales

Estas son algunas formas de conocer el alcance de los casos de uso de redes eBPF:

1. Modifica el programa XDP de ejemplo **ping()** para que genere información de traza distinta para las respuestas a ping y para las solicitudes de ping. En un paquete de red, la cabecera ICMP va justo después de la cabecera IP (igual que la cabecera IP va justo después de la cabecera Ethernet). Puede que necesites usar **struct icmphdr** de _linux/icmp.h_, y comprobar si el campo de tipo es ICMP_ECHO o ICMP_ECHOREPLY.
2. Si quieres profundizar más en la programación XDP, te recomiendo [xdp-tutorial](https://github.com/xdp-project/xdp-tutorial) de xdp-project.
3. Usa [sslsniff](https://github.com/iovisor/bcc/blob/master/tools/sslsniff.py) del proyecto BCC para ver el contenido del tráfico cifrado.
4. Explora Cilium usando los tutoriales y laboratorios enlazados en [el sitio web de Cilium](https://cilium.io/get-started/).
5. Usa el editor de [_networkpolicy.io_](https://networkpolicy.io/) para visualizar el efecto de las políticas de red en un despliegue de Kubernetes.
