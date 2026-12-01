import 'package:flutter/material.dart';

/// Personal DC ADB fixture: a tiny app used only to test install, launch, metrics and integration tests.
void main() => runApp(const FixtureApp());

class FixtureApp extends StatelessWidget {
  const FixtureApp({super.key});

  @override
  Widget build(BuildContext context) => const MaterialApp(title: 'PDC Fixture', home: CounterPage());
}

class CounterPage extends StatefulWidget {
  const CounterPage({super.key});

  @override
  State<CounterPage> createState() => _CounterPageState();
}

class _CounterPageState extends State<CounterPage> {
  int _count = 0;

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('Personal DC fixture')),
        body: Center(child: Text('count: $_count', key: const Key('count'))),
        floatingActionButton: FloatingActionButton(
          key: const Key('increment'),
          onPressed: () => setState(() => _count++),
          child: const Icon(Icons.add),
        ),
      );
}
