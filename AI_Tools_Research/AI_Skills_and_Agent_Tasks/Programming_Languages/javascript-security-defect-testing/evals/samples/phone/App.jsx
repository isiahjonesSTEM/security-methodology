// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
import React from 'react';
import { Linking } from 'react-native';
import AsyncStorage from '@react-native-async-storage/async-storage';
import { WebView } from 'react-native-webview';

export function keep(token) {
  return AsyncStorage.setItem('token', token); // EXPECT JS-MOB-02
}

export function follow(navigation) {
  Linking.addEventListener('url', (event) => navigation.navigate(event.url)); // EXPECT JS-MOB-03
}

export function Help({ onText }) {
  return <WebView source={{ uri: 'https://help.plant.example' }} originWhitelist={['*']} javaScriptEnabled onMessage={onText} />; // EXPECT JS-MOB-01
}
