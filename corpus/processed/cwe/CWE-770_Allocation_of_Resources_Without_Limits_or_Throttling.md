# CWE-770: Allocation of Resources Without Limits or Throttling
Source: MITRE CWE
URL: https://cwe.mitre.org/data/definitions/770.html
Version: CWE 5.0 (2026-10-28)
License: CWE © The MITRE Corporation, used under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html)

Abstraction: Base

## Description
[CWE-770: Allocation of Resources Without Limits or Throttling › Description]

The product allocates a reusable resource or group of resources on behalf of an actor without imposing any intended restrictions on the size or number of resources that can be allocated.

## Vulnerable Code Patterns
[CWE-770: Allocation of Resources Without Limits or Throttling › Vulnerable Code Patterns]

Typical vulnerable code for CWE-770 (Allocation of Resources Without Limits or Throttling), curated by this project (not MITRE text):
- Express: app.post('/login', handler)  no express-rate-limit  express.json() with no limit  bodyParser without size limit
- Python: request.get_data() / request.files read fully  no MAX_CONTENT_LENGTH  no rate limiting on login or OTP endpoints
- Unbounded pagination: Model.find().limit(req.query.limit)  ?limit=1000000  SELECT * with no LIMIT
- Java: new byte[request.getContentLength()]  ArrayList grows from input  unbounded thread pools Executors.newCachedThreadPool()
- Go: ioutil.ReadAll(r.Body) without http.MaxBytesReader  goroutine per request without limit
- C: malloc(user_size)  zip bombs  regex ReDoS  no timeouts on sockets or HTTP clients

Fix for CWE-770: Enforce limits on request size, upload size, pagination, memory, connections and execution time, and apply rate limiting/throttling per user or IP, especially on authentication endpoints.
See: REST Security Cheat Sheet, Authentication Cheat Sheet, File Upload Cheat Sheet.

## Common Consequences
[CWE-770: Allocation of Resources Without Limits or Throttling › Common Consequences]

- Scope: Availability; Impact: DoS: Resource Consumption (CPU), DoS: Resource Consumption (Memory), DoS: Resource Consumption (Other). When allocating resources without limits, an attacker could prevent other systems, applications, or processes from accessing the same type of resource. It can be easy for an attacker to consume many resources by rapidly making many requests or causing larger resources to be used than is needed.

## Potential Mitigations
[CWE-770: Allocation of Resources Without Limits or Throttling › Potential Mitigations]

**Phase: Requirements**

Clearly specify the minimum and maximum expectations for capabilities, and dictate which behaviors are acceptable when resource allocation reaches limits.

**Phase: Architecture and Design**

Limit the amount of resources that are accessible to unprivileged users. Set per-user limits for resources. Allow the system administrator to define these limits. Be careful to avoid CWE-410.

**Phase: Architecture and Design**

Design throttling mechanisms into the system architecture. The best protection is to limit the amount of resources that an unauthorized user can cause to be expended. A strong authentication and access control model will help prevent such attacks from occurring in the first place, and it will help the administrator to identify who is committing the abuse. The login application should be protected against DoS attacks as much as possible. Limiting the database access, perhaps by caching result sets, can help minimize the resources expended. To further limit the potential for a DoS attack, consider tracking the rate of requests received from users and blocking requests that exceed a defined rate threshold.

[CWE-770: Allocation of Resources Without Limits or Throttling › Potential Mitigations]

**Phase: Implementation** (Strategy: Input Validation)

Assume all input is malicious. Use an "accept known good" input validation strategy, i.e., use a list of acceptable inputs that strictly conform to specifications. Reject any input that does not strictly conform to specifications, or transform it into something that does.

When performing input validation, consider all potentially relevant properties, including length, type of input, the full range of acceptable values, missing or extra inputs, syntax, consistency across related fields, and conformance to business rules. As an example of business rule logic, "boat" may be syntactically valid because it only contains alphanumeric characters, but it is not valid if the input is only expected to contain colors such as "red" or "blue."

Do not rely exclusively on looking for malicious or malformed inputs. This is likely to miss at least one undesirable input, especially if the code's environment changes. This can give attackers enough room to bypass the intended validation. However, denylists can be useful for detecting potential attacks or determining which inputs are so malformed that they should be rejected outright.

[CWE-770: Allocation of Resources Without Limits or Throttling › Potential Mitigations]

**Phase: Architecture and Design**

For any security checks that are performed on the client side, ensure that these checks are duplicated on the server side, in order to avoid CWE-602. Attackers can bypass the client-side checks by modifying values after the checks have been performed, or by changing the client to remove the client-side checks entirely. Then, these modified values would be submitted to the server.

**Phase: Architecture and Design**

Mitigation of resource exhaustion attacks requires that the target system either:

- recognizes the attack and denies that user further access for a given amount of time, typically by using increasing time delays
- uniformly throttles all requests in order to make it more difficult to consume resources more quickly than they can again be freed.

The first of these solutions is an issue in itself though, since it may allow attackers to prevent the use of the system by a particular valid user. If the attacker impersonates the valid user, they may be able to prevent the user from accessing the server in question.

[CWE-770: Allocation of Resources Without Limits or Throttling › Potential Mitigations]

The second solution can be difficult to effectively institute -- and even when properly done, it does not provide a full solution. It simply requires more resources on the part of the attacker.

**Phase: Architecture and Design**

Ensure that protocols have specific limits of scale placed on them.

**Phase: Architecture and Design, Implementation**

If the program must fail, ensure that it fails gracefully (fails closed). There may be a temptation to simply let the program fail poorly in cases such as low memory conditions, but an attacker may be able to assert control before the software has fully exited. Alternately, an uncontrolled failure could cause cascading problems with other downstream components; for example, the program could send a signal to a downstream process so the process immediately knows that a problem has occurred and has a better chance of recovery.

Ensure that all failures in resource allocation place the system into a safe posture.

[CWE-770: Allocation of Resources Without Limits or Throttling › Potential Mitigations]

**Phase: Operation, Architecture and Design** (Strategy: Resource Limitation)

Use quotas or other resource-limiting settings provided by the operating system or environment. For example, when managing system resources in POSIX, setrlimit() can be used to set limits for certain types of resources, and getrlimit() can determine how many resources are available. However, these functions are not available on all operating systems.

When the current levels get close to the maximum that is defined for the application (see CWE-770), then limit the allocation of further resources to privileged users; alternately, begin releasing resources for less-privileged users. While this mitigation may protect the system from attack, it will not necessarily stop attackers from adversely impacting other users.

Ensure that the application performs the appropriate error checks and error handling in case resources become unavailable (CWE-703).

## Demonstrative Examples
[CWE-770: Allocation of Resources Without Limits or Throttling › Demonstrative Examples]

### Example 1
[CWE-770: Allocation of Resources Without Limits or Throttling › Demonstrative Examples › Example 1]

This code allocates a socket and forks each time it receives a new connection.

*Example code (Bad, C):*

```c
sock=socket(AF_INET, SOCK_STREAM, 0);
while (1) {
    newsock=accept(sock, ...);
    printf("A connection has been accepted\n");
    pid = fork();
}
```

The program does not track how many connections have been made, and it does not limit the number of connections. Because forking is a relatively expensive operation, an attacker would be able to cause the system to run out of CPU, processes, or memory by making a large number of connections. Alternatively, an attacker could consume all available connections, preventing others from accessing the system remotely.

### Example 2
[CWE-770: Allocation of Resources Without Limits or Throttling › Demonstrative Examples › Example 2]

In the following example a server socket connection is used to accept a request to store data on the local file system using a specified filename. The method openSocketConnection establishes a server socket to accept requests from a client. When a client establishes a connection to this service the getNextMessage method is first used to retrieve from the socket the name of the file to store the data, the openFileToWrite method will validate the filename and open a file to write to on the local file system. The getNextMessage is then used within a while loop to continuously read data from the socket and output the data to the file until there is no longer any data from the socket.

*Example code (Bad, C):*

```c
int writeDataFromSocketToFile(char *host, int port)
{

    char filename[FILENAME_SIZE];
    char buffer[BUFFER_SIZE];
    int socket = openSocketConnection(host, port);

    if (socket < 0) {
        printf("Unable to open socket connection");
        return(FAIL);
    }
    if (getNextMessage(socket, filename, FILENAME_SIZE) > 0) {
        if (openFileToWrite(filename) > 0) {
            while (getNextMessage(socket, buffer, BUFFER_SIZE) > 0){
                if (!(writeToFile(buffer) > 0))
                    break;
            }
        }
        closeFile();
    }
    closeSocket(socket);
}
```

[CWE-770: Allocation of Resources Without Limits or Throttling › Demonstrative Examples › Example 2]

This example creates a situation where data can be dumped to a file on the local file system without any limits on the size of the file. This could potentially exhaust file or disk resources and/or limit other clients' ability to access the service.

### Example 3
[CWE-770: Allocation of Resources Without Limits or Throttling › Demonstrative Examples › Example 3]

In the following example, the processMessage method receives a two dimensional character array containing the message to be processed. The two-dimensional character array contains the length of the message in the first character array and the message body in the second character array. The getMessageLength method retrieves the integer value of the length from the first character array. After validating that the message length is greater than zero, the body character array pointer points to the start of the second character array of the two-dimensional character array and memory is allocated for the new body character array.

*Example code (Bad, C):*

```c
/* process message accepts a two-dimensional character array of the form [length][body] containing the message to be processed */
int processMessage(char **message)
{
    char *body;

    int length = getMessageLength(message[0]);

    if (length > 0) {
        body = &message[1][0];
        processMessageBody(body);
        return(SUCCESS);
    }
    else {
        printf("Unable to process message; invalid message length");
        return(FAIL);
    }
}
```

[CWE-770: Allocation of Resources Without Limits or Throttling › Demonstrative Examples › Example 3]

This example creates a situation where the length of the body character array can be very large and will consume excessive memory, exhausting system resources. This can be avoided by restricting the length of the second character array with a maximum length check

Also, consider changing the type from 'int' to 'unsigned int', so that you are always guaranteed that the number is positive. This might not be possible if the protocol specifically requires allowing negative values, or if you cannot control the return value from getMessageLength(), but it could simplify the check to ensure the input is positive, and eliminate other errors such as signed-to-unsigned conversion errors (CWE-195) that may occur elsewhere in the code.

*Example code (Good, C):*

```c
unsigned int length = getMessageLength(message[0]);
if ((length > 0) && (length < MAX_LENGTH)) {...}
```

### Example 4
[CWE-770: Allocation of Resources Without Limits or Throttling › Demonstrative Examples › Example 4]

In the following example, a server object creates a server socket and accepts client connections to the socket. For every client connection to the socket a separate thread object is generated using the ClientSocketThread class that handles request made by the client through the socket.

*Example code (Bad, Java):*

```java
public void acceptConnections() {
    try {
        ServerSocket serverSocket = new ServerSocket(SERVER_PORT);
        int counter = 0;
        boolean hasConnections = true;
        while (hasConnections) {
            Socket client = serverSocket.accept();
            Thread t = new Thread(new ClientSocketThread(client));
            t.setName(client.getInetAddress().getHostName() + ":" + counter++);
            t.start();
        }
        serverSocket.close();

    } catch (IOException ex) {...}
}
```

[CWE-770: Allocation of Resources Without Limits or Throttling › Demonstrative Examples › Example 4]

In this example there is no limit to the number of client connections and client threads that are created. Allowing an unlimited number of client connections and threads could potentially overwhelm the system and system resources.

The server should limit the number of client connections and the client threads that are created. This can be easily done by creating a thread pool object that limits the number of threads that are generated.

*Example code (Good, Java):*

```java
public static final int SERVER_PORT = 4444;
public static final int MAX_CONNECTIONS = 10;
...

public void acceptConnections() {
    try {
        ServerSocket serverSocket = new ServerSocket(SERVER_PORT);
        int counter = 0;
        boolean hasConnections = true;
        while (hasConnections) {
            hasConnections = checkForMoreConnections();
            Socket client = serverSocket.accept();
            Thread t = new Thread(new ClientSocketThread(client));
            t.setName(client.getInetAddress().getHostName() + ":" + counter++);
            ExecutorService pool = Executors.newFixedThreadPool(MAX_CONNECTIONS);
            pool.execute(t);
        }
        serverSocket.close();

    } catch (IOException ex) {...}
}
```

### Example 5
[CWE-770: Allocation of Resources Without Limits or Throttling › Demonstrative Examples › Example 5]

An unnamed web site allowed a user to purchase tickets for an event. A menu option allowed the user to purchase up to 10 tickets, but the back end did not restrict the actual number of tickets that could be purchased [REF-667].

### Example 6
[CWE-770: Allocation of Resources Without Limits or Throttling › Demonstrative Examples › Example 6]

Here the problem is that every time a connection is made, more memory is allocated. So if one just opened up more and more connections, eventually the machine would run out of memory.

*Example code (Bad, C):*

```c
bar connection() {
    foo = malloc(1024);
    return foo;
}

endConnection(bar foo) {
    free(foo);
}

int main() {
    while(1) {
        foo=connection();
    }

    endConnection(foo)
}
```

## Related Weaknesses
[CWE-770: Allocation of Resources Without Limits or Throttling › Related Weaknesses]

- ChildOf CWE-400: Uncontrolled Resource Consumption
- ChildOf CWE-665: Improper Initialization
