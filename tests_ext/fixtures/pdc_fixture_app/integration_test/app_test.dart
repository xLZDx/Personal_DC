import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:fixture/main.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('increment button raises the counter from 0 to 2', (tester) async {
    await tester.pumpWidget(const FixtureApp());
    expect(find.text('count: 0'), findsOneWidget);
    await tester.tap(find.byKey(const Key('increment')));
    await tester.tap(find.byKey(const Key('increment')));
    await tester.pumpAndSettle();
    expect(find.text('count: 2'), findsOneWidget);
  });
}
