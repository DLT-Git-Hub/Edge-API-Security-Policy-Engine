Edge API Security Policy Engine

The 4 primary stages within EdgePolicy.java were built by Daniel Lugo-Thielen Jr. as a part of CSUS's CSC 138 (Computer Network Fundamentals) course.
Main.java, the Makefile, test traces, and helper sections of EdgePolicy.java were provided by Professor Daryll Posnett, who gave his permission to share and publish his code alongside my own student work.

//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

This project is about creating a three-stage perimeter policy engine that includes rate limiting, BOLA authorization, and positive allowlist schema validation to simulate protecting backend services. 
(The aforementioned fourth stage is evaluating the full ordered defense-in-depth pipeline)


//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

> Build and run using the makefile:

make
java Main test_tr/clean.trace

> Run all provided traces using the makefile:

make test

> Clean all .class files:

make clean

//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

> Build and run all provided traces using javac and java:

javac -Xlint:all -Werror Main.java EdgePolicy.java && \
java Main test_tr/clean.trace && \
java Main test_tr/ratelimit.trace && \
java Main test_tr/bola.trace && \
java Main test_tr/schema.trace && \
java Main test_tr/mixed.trace

> Clean all .class files:

rm -f *.class